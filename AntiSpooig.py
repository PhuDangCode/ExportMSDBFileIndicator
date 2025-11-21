import os
import json
import requests
from typing import List, Dict, Any

TENANT_ID = "815be37c-9cd0-4c8a-b97a-e56a7e731295"
CLIENT_ID = "b0fb4d0f-efe6-4c08-b764-e18368d7a4e7"
CLIENT_SECRET = "3jw8Q~UDGUW.NAr4Lw8ryeytB2kh_WjFyZ6ifaeE"

AUTH_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/token"
SCOPE = "https://api.securitycenter.windows.com/.default"
API_URL = "https://api.securitycenter.windows.com/internal/token/refresh"


def get_access_token() -> str:
    if not CLIENT_SECRET:
        raise RuntimeError("MDE_APP_SECRET environment variable is not set.")

    data = {
        "client_id": CLIENT_ID,
        "scope": SCOPE,
        "client_secret": CLIENT_SECRET,
        "grant_type": "client_credentials",
    }

    response = requests.post(AUTH_URL, data=data)
    response.raise_for_status()
    token = response.json()["access_token"]
    return token


def force_token_refresh_for_devices(device_ids: List[str]) -> Dict[str, Any]:
    token = get_access_token()

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    results: Dict[str, Any] = {}

    for device_id in device_ids:
        payload = {
            "MachineId": device_id,
            "RequestorComment": "Forcing reauthentication flow on device",
            "Type": "TokenRefreshRequest",
            "Reregister": True,
        }

        try:
            resp = requests.post(API_URL, headers=headers, json=payload)
            # If status is 2xx, OK; otherwise, capture error
            try:
                body = resp.json()
            except ValueError:
                body = resp.text

            results[device_id] = {
                "status_code": resp.status_code,
                "ok": resp.ok,
                "response": body,
            }

            print(f"[{device_id}] {resp.status_code} - {body}")
        except Exception as e:
            results[device_id] = {
                "status_code": None,
                "ok": False,
                "error": str(e),
            }
            print(f"[{device_id}] ERROR: {e}")

    return results


if __name__ == "__main__":
    # TODO: Replace with your real list of DeviceIds (MachineId from MDE)
    device_ids_to_refresh = [
        "device-id-1",
    ]

    results = force_token_refresh_for_devices(device_ids_to_refresh)

    # Pretty-print summary
    print("\n=== SUMMARY ===")
    print(json.dumps(results, indent=2))
