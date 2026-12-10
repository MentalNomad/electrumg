"""Policy for optional services that are not qualified for ElectrumG."""

from . import constants
from .i18n import _
from .util import UserFacingException


def is_btg_network() -> bool:
    return constants.net.NET_NAME.startswith('btg_')


def require_qualified_service(service: str, recovery: str = '') -> None:
    """Reject an optional service before it can touch a device or remote endpoint."""
    if not is_btg_network():
        return
    message = f"{service} is unavailable in ElectrumG because it has not been qualified for BTG."
    if recovery:
        message += f" {recovery}"
    raise UserFacingException(_(message))


def require_supported_gui(gui_name: str) -> None:
    if is_btg_network() and gui_name == 'qml':
        raise UserFacingException(_(
            "The QML/mobile interface is not qualified for BTG. Use the Qt, text, or stdio desktop interface."
        ))
