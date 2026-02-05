import requests
from config import GUVI_CALLBACK_URL


def send_final_callback(session_id, intelligence, total_messages):

    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": total_messages,
        "extractedIntelligence": {
            "bankAccounts": intelligence.get("bankAccounts", []),
            "upiIds": intelligence.get("upiIds", []),
            "phishingLinks": intelligence.get("phishingLinks", []),
            "phoneNumbers": intelligence.get("phoneNumbers", []),
            "suspiciousKeywords": intelligence.get("suspiciousKeywords", [])
        },
        "agentNotes": "Scammer used urgency tactics and payment redirection"
    }

    try:
        response = requests.post(
            GUVI_CALLBACK_URL,
            json=payload,
            timeout=5
        )

        print("✅ GUVI Callback Sent")
        print("Status:", response.status_code)
        print("Response:", response.text)

    except Exception as e:
        print("❌ Callback Failed:", e)
