"""What to do by hand when an action did not happen."""

from contracts import ActionType

MANUAL_STEPS: dict[ActionType, str] = {
    "revoke_sessions": "End every active session of {target} in the identity provider.",
    "reset_password": "Reset the password of {target} and require a new one at next sign-in.",
    "block_ip": "Block {target} at the firewall or secure gateway.",
    "isolate_host": "Disconnect {target} from the network, or isolate it in the endpoint console.",
}


def manual_step(action: ActionType, target: str) -> str:
    return MANUAL_STEPS[action].format(target=target)
