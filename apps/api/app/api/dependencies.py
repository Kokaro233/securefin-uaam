from typing import Annotated

from fastapi import Depends

from app.api.v1.sessions import current_user
from app.modules.identity.models import User

Actor = Annotated[User, Depends(current_user)]
