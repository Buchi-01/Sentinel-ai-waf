from datetime import datetime
from storage.firebase_db import db


def log_to_firebase(
    ip,
    attack_type,
    threat_score,
    decision,
    path,
    method,
    payload,
):
    try:
        db.collection("attack_logs").add({
            "timestamp": datetime.utcnow().isoformat(),
            "ip_address": ip,
            "attack_type": attack_type,
            "threat_score": threat_score,
            "decision": decision,
            "path": path,
            "method": method,
            "payload": payload,
        })

        print("✅ Firebase log saved successfully")

    except Exception as e:
        print("❌ Firebase Error:", e)