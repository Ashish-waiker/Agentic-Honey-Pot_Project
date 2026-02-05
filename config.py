import os

API_KEY = os.getenv("API_KEY")

GUVI_CALLBACK_URL = os.getenv(
    "GUVI_CALLBACK_URL",
    "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
)

MAX_TURNS = 6
SCAM_THRESHOLD = 0.8
SUSPICIOUS_THRESHOLD = 0.4
