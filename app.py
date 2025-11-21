from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware

import csv
import io
import os
import tempfile
import requests

# ================== CONFIG ==================
TENANT_ID = "815be37c-9cd0-4c8a-b97a-e56a7e731295"
CLIENT_ID = "af62d578-af7d-4969-9bb9-95594a87263c"
CLIENT_SECRET = "-ZE8Q~akM9cA4AA1Q3tr.5JHleRXLt6D-MvEsb3j"

RESOURCE_APP_ID_URI = "https://api.securitycenter.microsoft.com"
OAUTH_URL = f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/token"
FILES_ENDPOINT = "https://api.securitycenter.microsoft.com/api/files"

# Very simple in-memory storage (good enough for single-user/local use)
last_results = {
    "found_path": None,
    "not_found_path": None,
}
# ============================================

app = FastAPI()

# If frontend is served from same origin you can remove this.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_token() -> str:
    """Get OAuth token using client credentials."""
    body = {
        "resource": RESOURCE_APP_ID_URI,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "grant_type": "client_credentials",
    }

    resp = requests.post(OAUTH_URL, data=body)
    try:
        resp.raise_for_status()
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error getting token: {resp.status_code} {resp.text}",
        ) from e

    token = resp.json().get("access_token")
    if not token:
        raise HTTPException(status_code=500, detail="No access_token in token response")
    return token


@app.post("/upload-indicators")
async def upload_indicators(file: UploadFile = File(...)):
    """
    Upload Defender indicator CSV.
    Reads 'Indicator Value' column, checks each hash against MDE file API,
    and writes two CSVs: Found / NotFound.
    """
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a .csv file")

    # Read file content
    content = await file.read()
    text = content.decode("utf-8-sig")

    # Parse CSV (comma-separated)
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV has no header row")

    if "Indicator Value" not in reader.fieldnames:
        raise HTTPException(
            status_code=400,
            detail="CSV must contain 'Indicator Value' column",
        )

    original_fields = reader.fieldnames

    # Create temp files to store results
    tmp_found = tempfile.NamedTemporaryFile(delete=False, suffix=".csv", mode="w", newline="", encoding="utf-8")
    tmp_not_found = tempfile.NamedTemporaryFile(delete=False, suffix=".csv", mode="w", newline="", encoding="utf-8")

    found_fieldnames = original_fields + [
        "Sha1",
        "Sha256",
        "Md5",
        "GlobalPrevalence",
        "DeterminationType",
        "DeterminationValue",
    ]
    not_found_fieldnames = original_fields + ["LookupStatus"]

    found_writer = csv.DictWriter(tmp_found, fieldnames=found_fieldnames)
    not_found_writer = csv.DictWriter(tmp_not_found, fieldnames=not_found_fieldnames)

    found_writer.writeheader()
    not_found_writer.writeheader()

    token = get_token()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    count_total = 0
    count_found = 0
    count_not_found = 0

    for row in reader:
        hash_value = (row.get("Indicator Value") or "").strip()
        if not hash_value:
            continue

        count_total += 1
        url = f"{FILES_ENDPOINT}/{hash_value}"

        try:
            resp = requests.get(url, headers=headers)

            if resp.status_code == 200:
                data = resp.json()
                out_row = dict(row)
                out_row.update({
                    "Sha1": data.get("sha1"),
                    "Sha256": data.get("sha256"),
                    "Md5": data.get("md5"),
                    "GlobalPrevalence": data.get("globalPrevalence"),
                    "DeterminationType": data.get("determinationType"),
                    "DeterminationValue": data.get("determinationValue"),
                })
                found_writer.writerow(out_row)
                count_found += 1

            elif resp.status_code == 404:
                out_row = dict(row)
                out_row["LookupStatus"] = "NotInMicrosoftDB"
                not_found_writer.writerow(out_row)
                count_not_found += 1

            else:
                out_row = dict(row)
                out_row["LookupStatus"] = f"Error {resp.status_code}"
                not_found_writer.writerow(out_row)
                count_not_found += 1

        except Exception as e:
            out_row = dict(row)
            out_row["LookupStatus"] = f"Exception: {e}"
            not_found_writer.writerow(out_row)
            count_not_found += 1

    tmp_found.close()
    tmp_not_found.close()

    # Store paths for export endpoints
    last_results["found_path"] = tmp_found.name
    last_results["not_found_path"] = tmp_not_found.name

    return JSONResponse(
        {
            "total": count_total,
            "found": count_found,
            "not_found": count_not_found,
        }
    )


@app.get("/export-found")
def export_found():
    path = last_results.get("found_path")
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="No processed file to export")
    return FileResponse(
        path,
        filename="DefenderFileLookup_Found.csv",
        media_type="text/csv",
    )


@app.get("/export-not-found")
def export_not_found():
    path = last_results.get("not_found_path")
    if not path or not os.path.exists(path):
        raise HTTPException(status_code=404, detail="No processed file to export")
    return FileResponse(
        path,
        filename="DefenderFileLookup_NotFound.csv",
        media_type="text/csv",
    )
