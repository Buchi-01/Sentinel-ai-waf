import firebase_admin
from firebase_admin import credentials, firestore
from pathlib import Path

# Path to the service account key
cred = credentials.Certificate(
    Path(__file__).resolve().parent.parent / "firebase_key.json"
)

# Initialize Firebase only once
if not firebase_admin._apps:
    firebase_admin.initialize_app(cred)

db = firestore.client()
