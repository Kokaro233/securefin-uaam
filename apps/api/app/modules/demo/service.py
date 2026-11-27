from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

from sqlalchemy import select
from starlette.exceptions import HTTPException

from app.integrations.redis.sessions import SessionStore, fingerprint
from app.modules.audit.service import record
from app.modules.authorization.policy import ROLE_PERMISSIONS, Permission, require
from app.modules.email_verification.challenges import STEP_UP
from app.modules.identity.models import DemoSandbox, MfaCredential, User
from app.modules.mfa.service import matching_step
from app.modules.mfa.step_up import binding
from app.modules.sessions.tokens import Tokens


class DemoStore(SessionStore):
    def key(self, jti):
        return "securefin:demo-session:" + fingerprint(jti)

    def index(self, user_id):
        return "securefin:demo-actor-sessions:" + fingerprint(str(user_id))


def now():
    return datetime.now(UTC)


def actor_view(actor):
    return {key: actor[key] for key in ("id", "email", "full_name", "role", "status", "email_verified")}


# Only these three accounts can be switched to. The rest are customers for staff and admins to look up.
SWITCHABLE = ("CUS-1001", "STF-1004", "ADM-1003")
# I added Belle and Ethan as customers too, so the support page lists five customers, CUS-1001 to CUS-1005.
EXTRA_CUSTOMERS = (("Belle", "CUS-1003"), ("Ethan", "CUS-1004"))


def person(name, code, role, email):
    return {"id": str(uuid4()), "code": code, "full_name": name, "email": email, "role": role, "status": "ACTIVE",
            "email_verified": True, "auth_version": 1, "balance": "8450.00" if code == "CUS-1001" else "1250.00"}


def seed():
    actors = [person(name, code, role, name.lower() + "@example.com") for name, code, role in (
        ("Belle", "ADM-1003", "System_Admin"), ("Caro", "CUS-1002", "Customer"), ("Ethan", "STF-1004", "Support_Staff"),
        ("Janice", "CUS-1005", "Customer"), ("Nat", "CUS-1001", "Customer"))]
    return upgrade({"version": 1, "actors": actors, "sessions": [], "events": []})


def upgrade(state):
    # Sandboxes made before version 2 miss the extra customers, so I add them without touching sessions or events.
    if state["version"] < 2:
        state["actors"] += [person(name, code, "Customer", name.lower() + ".customer@example.com")
                            for name, code in EXTRA_CUSTOMERS if all(row["code"] != code for row in state["actors"])]
        state["version"] = 2
    return state


class Demo:
    def __init__(self, sessions):
        self.sessions = sessions
        self.tokens = Tokens(sessions.tokens.signer, sessions.tokens.issuer, sessions.tokens.audience + ":demo")
        self.store = DemoStore(sessions.store.redis)

    @asynccontextmanager
    async def context(self, root, root_token, demo_token=None):
        verified = self.sessions.tokens.verify(root_token)
        if not verified:
            raise HTTPException(401)
        _, parent = verified
        async with self.sessions.database.transaction() as db:
            user = await db.get(User, root.id, with_for_update=True)
            if (not user or user.status != "ACTIVE" or not user.email_verified
                    or user.auth_version != parent["auth_version"] or user.role != parent["role"]
                    or not await self.sessions.store.contains(parent["jti"], root_token)):
                raise HTTPException(401)
            box = await db.scalar(select(DemoSandbox).where(DemoSandbox.owner_user_id == root.id).with_for_update())
            state = upgrade(deepcopy(box.state)) if box else None
            child, actor, claims = None, None, None
            if demo_token is not None:
                checked = self.tokens.verify(demo_token)
                if not checked or not box or box.expires_at <= now():
                    raise HTTPException(401)
                actor_id, claims = checked
                child = next((row for row in state["sessions"] if row["id"] == claims["jti"]), None)
                actor = next((row for row in state["actors"] if row["id"] == str(actor_id)), None)
                if (not child or not actor or child["parent"] != fingerprint(parent["jti"])
                        or child["actor_id"] != actor["id"] or child["revoked"] or child["expires_at"] <= now().timestamp()
                        or actor["status"] != "ACTIVE" or actor["role"] != claims["role"]
                        or actor["auth_version"] != claims["auth_version"]
                        or not await self.store.contains(claims["jti"], demo_token)):
                    raise HTTPException(401)
            ctx = SimpleNamespace(db=db, root=user, parent=parent, box=box, state=state,
                                  child=child, actor=actor, claims=claims)
            yield ctx
            if ctx.box:
                ctx.box.state = ctx.state

    async def event(self, ctx, action, target=None):
        if len(ctx.state["events"]) >= 1000:
            raise HTTPException(409)
        event_id = uuid4()
        # The normal audit log keeps the real person who did this. I keep the sandbox details scoped to this owner only.
        recorded = await record(ctx.db, getattr(ctx, "request_id", event_id), "DEMO_" + action, ctx.root.id, subject_id=ctx.root.id)
        ctx.state["events"].append({"event_id": str(recorded), "request_id": str(getattr(ctx, "request_id", event_id)),
            "actor_id": ctx.actor["id"] if ctx.actor else None, "subject_id": target,
            "event_type": action, "result": "SUCCESS", "occurred_at": now().isoformat(), "archive_status": "NOT_QUEUED"})

    async def issue(self, ctx, actor):
        stamp = int(now().timestamp())
        # I ask for a fresh MFA sign-in on the parent account before entering demo or switching identity.
        if stamp - ctx.parent["iat"] > 300:
            raise HTTPException(401)
        if actor["status"] != "ACTIVE" or actor["role"] not in ROLE_PERMISSIONS or actor["code"] not in SWITCHABLE:
            raise HTTPException(403)
        rows = ctx.state["sessions"]
        rows[:] = [row for row in rows if row["expires_at"] > stamp and not row["revoked"]]
        if len([row for row in rows if not row["revoked"] and row["expires_at"] > stamp]) >= 12 or len(rows) >= 128:
            raise HTTPException(429, headers={"Retry-After": "900"})
        if ctx.child:
            ctx.child["revoked"] = True
            await self.store.revoke(ctx.child["id"])
        token, claims = await self.tokens.issue(SimpleNamespace(id=actor["id"], role=actor["role"], auth_version=actor["auth_version"]))
        expiry = min(claims["exp"], ctx.parent["exp"], int(ctx.box.expires_at.timestamp()))
        rows.append({"id": claims["jti"], "actor_id": actor["id"], "parent": fingerprint(ctx.parent["jti"]),
                     "issued_at": stamp, "expires_at": expiry, "revoked": False})
        await self.store.create(claims["jti"], token, expiry, f"{ctx.box.id}:{actor['id']}")
        ctx.actor = actor
        await self.event(ctx, "IDENTITY_SELECTED", actor["id"])
        return {"token": token, "expires_at": expiry, "context": self.view(ctx)}

    def view(self, ctx):
        return {"mode": "demo", "context_id": str(ctx.box.id) + ":" + ctx.actor["id"],
                "person": actor_view(ctx.actor), "permissions": sorted(ROLE_PERMISSIONS[ctx.actor["role"]]),
                "actors": [actor_view(actor) for actor in ctx.state["actors"] if actor["status"] == "ACTIVE" and actor["code"] in SWITCHABLE],
                "real_name": ctx.root.full_name}

    def target(self, ctx, target):
        actor = next((row for row in ctx.state["actors"] if row["id"] == str(target) or row["code"] == str(target)), None)
        if not actor:
            raise HTTPException(404)
        return actor

    def permit(self, ctx, permission):
        require(SimpleNamespace(role=ctx.actor["role"], status=ctx.actor["status"]), permission)

    async def step_up(self, ctx, form):
        permission = Permission(form.action)
        self.permit(ctx, permission)
        self.target(ctx, form.target_id)
        credential = await ctx.db.get(MfaCredential, ctx.root.id)
        auth = self.sessions.mfa.auth
        if not credential or not credential.enabled_at or not await auth.password_work(auth.verify, ctx.root.password_hash, form.password.get_secret_value()):
            raise HTTPException(403)
        secret = await self.sessions.mfa.decrypt(ctx.root, credential)
        accepted = matching_step(secret, form.code, credential.last_accepted_step, now())
        if accepted is None:
            raise HTTPException(403)
        credential.last_accepted_step = accepted
        value = form.value.get_secret_value() if form.value else None
        proof = binding(auth, ctx.child["id"], "demo:" + form.action, form.target_id, value)
        challenge, ticket = await auth.challenges.issue(ctx.db, ctx.root, STEP_UP, binding=proof)
        return {"challenge_id": challenge, "ticket": ticket}

    async def mutate(self, ctx, target_id, action, value, proof):
        self.permit(ctx, Permission(action))
        target = self.target(ctx, target_id)
        auth = self.sessions.mfa.auth
        bound = await self.sessions.mfa.bind(ctx.db, proof.challenge_id, proof.ticket.get_secret_value(), STEP_UP)
        expected = binding(auth, ctx.child["id"], "demo:" + action, target_id, value)
        if not bound or bound[0].id != ctx.root.id or bound[1].binding != expected:
            raise HTTPException(403)
        if action == "change_role" and value not in ROLE_PERMISSIONS:
            raise HTTPException(422)
        if action == "change_status" and value not in ("ACTIVE", "DISABLED"):
            raise HTTPException(422)
        if action in ("change_role", "change_status") and target["id"] == ctx.actor["id"]:
            raise HTTPException(409)
        if action == "revoke_sessions" and value is not None:
            raise HTTPException(422)
        if (target["role"] == "System_Admin" and target["status"] == "ACTIVE"
                and (action == "change_role" and value != "System_Admin" or action == "change_status" and value == "DISABLED")
                and sum(row["role"] == "System_Admin" and row["status"] == "ACTIVE" for row in ctx.state["actors"]) <= 1):
            raise HTTPException(409)
        bound[1].consumed_at = now()
        if action == "change_role":
            target["role"] = value
        elif action == "change_status":
            target["status"] = value
        target["auth_version"] += 1
        for row in ctx.state["sessions"]:
            if row["actor_id"] == target["id"]:
                row["revoked"] = True
                await self.store.revoke(row["id"])
        await self.event(ctx, action.upper(), target["id"])
        return actor_view(target)
