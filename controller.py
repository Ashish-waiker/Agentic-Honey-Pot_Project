import re
from collections import defaultdict
from typing import Dict, Tuple
from llm_client import generate_reply_llm

# -----------------------
# Regex for intelligence
# -----------------------

UPI_REGEX = r"\b[\w\.-]+@[\w\.-]+\b"

# Improved Indian phone regex
PHONE_REGEX = r"(?:\+91[\-\s]?|91[\-\s]?|0)?[6-9]\d{9}"

URL_REGEX = r"https?://[^\s]+"

# Bank account numbers (9–18 digits)
BANK_REGEX = r"\b\d{11,18}\b"

SUSPICIOUS_KEYWORDS = [
    "send", "pay", "transfer", "deposit",
    "blocked", "suspended", "verify", "verification",
    "urgent", "immediately", "avoid suspension",
    "kyc", "account", "bank"
]

AMOUNT_REGEX = r"(₹\s?\d+|\b(rs|inr)\s?\d+)"

OTP_REGEX = r"\botp\b|\bone[-\s]?time password\b"


# -----------------------
# Helper for deduplication
# -----------------------
def add_unique(existing, new_items):
    return list(set(existing + new_items))


class AgentController:

    def __init__(self, max_turns: int = 6, scam_thresh: float = 0.8, suspicious_thresh: float = 0.4):

        self.sessions = defaultdict(lambda: {
            "turns": 0,
            "goals": {"need_upi": True, "need_phone": True, "need_link": True},
            "intelligence": {
                "upiIds": [],
                "phoneNumbers": [],
                "phishingLinks": [],
                "bankAccounts": [],
                "suspiciousKeywords": []
            },
            "history": []
        })

        self.max_turns = max_turns
        self.scam_thresh = scam_thresh
        self.suspicious_thresh = suspicious_thresh


    # --------------------
    # Main handler
    # --------------------
    def handle_turn(self, session_id: str, incoming_text: str, scam_confidence: float, metadata: Dict = None) -> Tuple[str, bool, str]:

        # Decide mode
        if scam_confidence >= self.scam_thresh:
            mode = "aggressive"
        elif scam_confidence >= self.suspicious_thresh:
            mode = "probe"
        else:
            mode = "benign"

        # Benign reply
        if mode == "benign":
            reply = self._generate_benign_reply(incoming_text)
            return reply, False, mode

        session = self.sessions[session_id]
        session["turns"] += 1

        session["history"].append({"role": "scammer", "text": incoming_text})

        # Extract intelligence
        self._extract_intelligence(incoming_text, session)

        # Plan strategy
        strategy = self._plan_strategy(session, incoming_text, mode)

        # Generate reply
        reply = self._generate_reply_llm(strategy, incoming_text, session, mode)

        session["history"].append({"role": "agent", "text": reply})

        # Stop condition
        should_finalize = self._check_stop_condition(session, mode)

        return reply, should_finalize, mode


    # --------------------
    # Strategy Planner
    # --------------------
    def _plan_strategy(self, session: Dict, text: str, mode: str) -> str:

        text_lower = text.lower()
        goals = session["goals"]

        if mode == "probe":
            if any(k in text_lower for k in ["blocked", "suspended", "urgent", "immediately"]):
                return "ask_reason"
            return "confirm_legitimacy"

        if any(k in text_lower for k in ["send", "pay", "upi", "transfer", "amount"]):
            return "collect_payment"

        if any(k in text_lower for k in ["blocked", "suspended", "urgent", "immediately"]):
            return "ask_reason"

        if "http" in text_lower:
            return "confirm_legitimacy"

        if goals["need_upi"]:
            return "collect_payment"

        if goals["need_link"]:
            return "delay"

        return "ask_reason"


    # --------------------
    # LLM Reply Generator
    # --------------------
    def _generate_reply_llm(self, strategy: str, scammer_text: str, session: Dict, mode: str) -> str:

        history_text = "\n".join(
            [f"{h['role']}: {h['text']}" for h in session["history"][-6:]]
        )

        prompt = f"""
You are a normal bank customer. You are confused and cautious.
Do NOT reveal that you suspect a scam.

Conversation so far:
{history_text}

Latest message:
"{scammer_text}"

Strategy: {strategy}
Mode: {mode}

Guidelines:
- Reply in ONE short sentence (max 12 words)
- Sound natural and human
- ask_reason → ask why account is blocked
- confirm_legitimacy → ask for official proof
- collect_payment → ask for UPI/account details
- delay → hesitate and ask clarification
"""

        return generate_reply_llm(prompt).strip()


    # --------------------
    # Benign Reply
    # --------------------
    def _generate_benign_reply(self, text: str) -> str:

        prompt = f"""
Reply like a normal person.
One short friendly sentence.

Message in 10 words:
"{text}"
"""

        return generate_reply_llm(prompt).strip()


    # --------------------
    # Intelligence Extraction
    # --------------------
    def _extract_intelligence(self, text: str, session: Dict):

        text_lower = text.lower()
        intelligence = session["intelligence"]

        # -------- UPI --------
        upis = re.findall(UPI_REGEX, text)
        if upis:
            intelligence["upiIds"] = add_unique(intelligence["upiIds"], upis)
            session["goals"]["need_upi"] = False

        # -------- Phone --------
        phones = re.findall(PHONE_REGEX, text)
        if phones:
            intelligence["phoneNumbers"] = add_unique(intelligence["phoneNumbers"], phones)
            session["goals"]["need_phone"] = False

        # -------- URLs --------
        urls = re.findall(URL_REGEX, text)
        if urls:
            intelligence["phishingLinks"] = add_unique(intelligence["phishingLinks"], urls)
            session["goals"]["need_link"] = False

        # -------- Bank Accounts --------
        accounts = re.findall(BANK_REGEX, text)
        if accounts:
            intelligence["bankAccounts"] = add_unique(intelligence["bankAccounts"], accounts)

        # -------- Keywords --------
        found_keywords = []

        for kw in SUSPICIOUS_KEYWORDS:
            if re.search(rf"\b{kw}\b", text_lower):
                found_keywords.append(kw)

        if re.findall(AMOUNT_REGEX, text_lower):
            found_keywords.append("amount_mentioned")

        if re.search(OTP_REGEX, text_lower):
            found_keywords.append("otp_request")

        if found_keywords:
            intelligence["suspiciousKeywords"] = add_unique(
                intelligence["suspiciousKeywords"],
                found_keywords
            )


    # --------------------
    # Stop Condition
    # --------------------
    def _check_stop_condition(self, session: Dict, mode: str) -> bool:

        if session["turns"] >= self.max_turns:
            return True

        goals = session["goals"]
        collected = sum([
            not goals["need_upi"],
            not goals["need_phone"],
            not goals["need_link"]
        ])

        if collected >= 2 and mode != "benign":
            return True

        return False


    # --------------------
    # Expose Intelligence
    # --------------------
    def get_intelligence(self, session_id: str) -> Dict:
        return self.sessions[session_id]["intelligence"]
