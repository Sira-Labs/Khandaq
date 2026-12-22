"""``GET /api/adapters`` (spec 027): the adapters a run can use, for the console's run launcher.

Any signed-in user may read it: it describes the installed tools, not engagement data.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..adapters import all_manifests
from ..deps import current_user
from ..models import User
from ..schemas import AdapterOut
from ..settings import get_settings

router = APIRouter(prefix="/api", tags=["adapters"])


@router.get("/adapters", response_model=list[AdapterOut])
def list_adapters(_user: User = Depends(current_user)) -> list[AdapterOut]:
    # Spec 058: the operator's digest pin wins over the manifest's; the builtin echo has none.
    pins = get_settings().adapter_digest_map()
    return [
        AdapterOut(
            name=m.name,
            version=m.version,
            phases=m.phases,
            frameworks=m.frameworks,
            builtin=m.builtin,
            paces_requests=m.paces_requests,
            forwarder_paced=m.forwarder_paced,
            accepts_credential=m.accepts_credential,
            offline=m.offline,
            inputs=list(m.inputs),
            image=m.image,
            image_digest=None if m.builtin else pins.get(m.name) or m.image_digest,
        )
        for m in all_manifests()
    ]
