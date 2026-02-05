from fastapi import FastAPI, Request, Header, HTTPException
from controller import AgentController
from utils.classifier import predict_confidence
from callback import send_final_callback
from config import API_KEY
from dotenv import load_dotenv
import os

# -------------------------
# Load environment variables
# -------------------------
load_dotenv()

PORT = int(os.environ.get("PORT", 8000))

# -------------------------
# Initialize App & Agent
# -------------------------
app = FastAPI()
agent = AgentController()


# -------------------------
# Honeypot Endpoint
# -------------------------
@app.post("/honeypot")
async def honeypot_api(request: Request, x_api_key: str = Header(None)):

    # -------------------------
    # API KEY Authentication
    # -------------------------
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    # -------------------------
    # Parse request body
    # -------------------------
    body = await request.json()

    session_id = body["sessionId"]
    message_text = body["message"]["text"]
    metadata = body.get("metadata", {})

    # -------------------------
    # Scam Detection
    # -------------------------
    confidence = predict_confidence(message_text)

    # -------------------------
    # Agent Conversation Handling
    # -------------------------
    reply, finalize, mode = agent.handle_turn(
        session_id=session_id,
        incoming_text=message_text,
        scam_confidence=confidence,
        metadata=metadata
    )

    # -------------------------
    # Final Callback Logic
    # -------------------------
    session = agent.sessions[session_id]

    if finalize and not session.get("callback_sent", False):

        intelligence = agent.get_intelligence(session_id)
        total_turns = session["turns"]

        try:
            send_final_callback(
                session_id=session_id,
                intelligence=intelligence,
                total_messages=total_turns
            )

            # Prevent duplicate callbacks
            session["callback_sent"] = True

            print(f"✅ Callback triggered for session: {session_id}")

        except Exception as e:
            print(f"❌ Callback error for session {session_id}:", e)

    # -------------------------
    # Final API Response
    # -------------------------
    return {
        "status": "success",
        "reply": reply
    }
