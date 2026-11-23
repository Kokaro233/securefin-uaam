from enum import StrEnum

from starlette.exceptions import HTTPException


class Permission(StrEnum):
    VIEW_DEMO_ACCOUNT = "view_demo_account"
    LOOKUP_CUSTOMERS = "lookup_customers"
    LIST_USERS = "list_users"
    CHANGE_ROLE = "change_role"
    CHANGE_STATUS = "change_status"
    REVOKE_SESSIONS = "revoke_sessions"
    VIEW_AUDIT = "view_audit"


ROLE_PERMISSIONS = {
    "Customer": frozenset({Permission.VIEW_DEMO_ACCOUNT}),
    "Support_Staff": frozenset({Permission.LOOKUP_CUSTOMERS}),
    "System_Admin": frozenset({
        Permission.LOOKUP_CUSTOMERS, Permission.LIST_USERS, Permission.CHANGE_ROLE,
        Permission.CHANGE_STATUS, Permission.REVOKE_SESSIONS, Permission.VIEW_AUDIT,
    }),
}


def permissions(user):
    return ROLE_PERMISSIONS.get(user.role, frozenset()) if user.status == "ACTIVE" else frozenset()


def require(user, permission):
    if permission not in permissions(user):
        raise HTTPException(403)
