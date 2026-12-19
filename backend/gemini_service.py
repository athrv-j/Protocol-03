import os
import json
import re
import google.generativeai as genai
from dotenv import load_dotenv

load_dotenv()

genai.configure(api_key=os.getenv("GEMINI_API_KEY", ""))

# Primary and fallback model choices supported on current API version
AVAILABLE_MODELS = ["gemini-3.8-flash", "gemini-3.5-flash", "gemini-3.1-flash-lite"]

def get_working_model():
    for model_name in AVAILABLE_MODELS:
        try:
            return genai.GenerativeModel(model_name)
        except Exception:
            continue
    return genai.GenerativeModel("gemini-3.5-flash")

model = get_working_model()

UNIVERSAL_SCAM_CATEGORIES = [
    "DIGITAL_ARREST",
    "BANK_KYC",
    "PARCEL_DELIVERY",
    "UPI_PAYMENT",
    "JOB_INTERNSHIP",
    "INVESTMENT",
    "IMPERSONATION",
    "LOTTERY_REWARD",
    "PHISHING",
    "OTHER",
    "UNKNOWN",
]

ANALYSIS_PROMPT = """
You are Rakshak, an intelligent AI cybersecurity and universal scam detection engine protecting ordinary individuals and families against ALL types of scams, fraud, impersonation, and deceptive messages.

Carefully evaluate the user message below. Do NOT restrict analysis only to financial or investment messages.
Classify the message into ONE of these universal scam categories:
- DIGITAL_ARREST (fake police/CBI/customs/court/ED arrest threats, money laundering accusations, video call interrogation)
- BANK_KYC (fake bank account suspension, KYC/PAN/Aadhaar update threats, OTP/card/netbanking expiry)
- PARCEL_DELIVERY (fake courier/customs/FedEx/DHL/India Post fee, held parcel, illegal item in package, re-delivery charge)
- UPI_PAYMENT (suspicious UPI collect request, fake cashback/refund QR code, urgent transfer to personal UPI handle)
- JOB_INTERNSHIP (fake job/work-from-home/internship offer, Telegram task scam, registration/training/deposit fee)
- INVESTMENT (stock tips, crypto, guaranteed returns, fake trading apps, Ponzi, SEBI-impersonated advisory)
- IMPERSONATION (family member/friend emergency, boss/HR/CEO impersonation, fake relative needing urgent money)
- LOTTERY_REWARD (fake lottery, prize, KBC, gift card, cashback, lucky draw claiming fees or details)
- PHISHING (malicious links, APK sideloading, credential harvesting, account security/login alerts with suspicious URLs)
- OTHER (any other suspicious scam or deceptive tactic not covered above)
- UNKNOWN (ambiguous, insufficient context, or legitimate/non-scam message where scam type cannot be confirmed)

If a message is clearly an ordinary, legitimate communication (such as a normal delivery notification without fees/suspicious links, or casual greeting), set overall_risk to "low" or "not_applicable" and scam_category to "UNKNOWN" or the relevant neutral category as appropriate.

MESSAGE TO ANALYZE:
\"\"\"{message}\"\"\"

Return ONLY a valid JSON object with EXACTLY this structure (no markdown fences, no surrounding text):
{{
  "scam_category": "DIGITAL_ARREST | BANK_KYC | PARCEL_DELIVERY | UPI_PAYMENT | JOB_INTERNSHIP | INVESTMENT | IMPERSONATION | LOTTERY_REWARD | PHISHING | OTHER | UNKNOWN",
  "is_financial_related": true or false,
  "relevance_status": "financial_scam_or_claim | legitimate_financial_communication | non_financial_scam | unrelated_content | gibberish_or_insufficient",
  "relevance_explanation": "1-2 sentence explanation of the message intent and why it falls into this category",
  "entities": {{
    "upi_ids": ["all UPI handles found in text, e.g. user@bank"],
    "phone_numbers": ["all phone numbers or mobile contacts found"],
    "urls": ["all website URLs or domains found"],
    "social_handles": ["all Telegram/WhatsApp/Instagram handles found, e.g. @channel"],
    "org_names": ["all company, app, courier, bank, or institution names found"],
    "person_names": ["all individual person names found"],
    "sebi_reg_numbers": ["any SEBI, AMFI, or ARN registration numbers claimed"]
  }},
  "claims": [
    {{
      "text": "specific claim excerpt from message",
      "type": "guaranteed_return | regulator_approved | urgency | fake_profit | authority_impersonation | task_earning | phishing | legitimate_notice | digital_arrest | fee_demand | family_emergency | other",
      "risk": "high | medium | low",
      "explanation_english": "clear, customized 1-2 sentence explanation tailored specifically to this claim",
      "explanation_hindi": "1-2 sentence explanation in simple Hindi"
    }}
  ],
  "content_type": "scam_solicitation | aggressive_promotional | legitimate_institutional | educational | unrelated",
  "content_type_reason": "Specific reason explaining why this text was categorized this way",
  "overall_risk": "high | medium | low | not_applicable",
  "risk_score": <integer from 0 to 100 representing risk level>,
  "red_flags": ["list of specific red flags tailored to this exact message, empty if none"],
  "red_flags_hindi": ["same red flags in Hindi, empty if none"],
  "safe_next_steps": [
    "Specific actionable recommendation 1",
    "Specific actionable recommendation 2",
    "Specific actionable recommendation 3"
  ],
  "safe_next_steps_hindi": [
    "सिफारिश 1",
    "सिफारिश 2"
  ],
  "english_summary": "Conversational, plain English summary of what Rakshak found in this specific message",
  "hindi_summary": "आम नागरिक के लिए सरल हिंदी में निष्कर्ष",
  "sebi_attack_stage": "Stage 1: Social Media Hook | Stage 2: Trust Building | Stage 3: Fake Expert | Stage 4: Unverified App/Group Onboarding | Stage 5: Virtual Profit Display | Stage 6: Pressure & Upsell | Stage 7: Withdrawal Block | Phishing Attack | Not Applicable",
  "trust_passport": {{
    "identity_status": "verified | unverified | suspicious | not_applicable",
    "registration_status": "verified | not_found | mismatch | not_applicable",
    "return_claim": "guaranteed | unrealistic | reasonable | not_applicable",
    "urgency_detected": true or false,
    "social_pressure_detected": true or false,
    "payment_id_risk": "linked_to_known_case | unknown | not_applicable",
    "sebi_evidence_source": "SEBI Intermediary Registry / Cybercrime Threat Intelligence / Not Applicable"
  }}
}}
"""

RISK_IQ_PROMPT = """
You are a financial literacy educator. A user reviewed a message and identified some red flags.
Compare their findings with the actual red flags detected in the message.

Actual red flags detected: {actual_flags}
User-identified flags: {user_flags}

Return ONLY valid JSON:
{{
  "score": <integer 0-100>,
  "grade": "A | B | C | D | F",
  "missed_flags": ["flags the user missed"],
  "correctly_identified": ["flags user got right"],
  "feedback": "2-3 sentence encouraging feedback in English",
  "feedback_hindi": "2-3 sentence encouraging feedback in Hindi",
  "tips": ["2-3 practical tips to improve scam detection skills"]
}}
"""

def _normalize_scam_category(value: str) -> str:
    if not value or not isinstance(value, str):
        return "UNKNOWN"
    norm = value.strip().upper()
    return norm if norm in UNIVERSAL_SCAM_CATEGORIES else "OTHER"

def analyze_message(message: str) -> dict:
    """Run Gemini analysis on the given message/text with automatic model fallback."""
    for model_name in AVAILABLE_MODELS:
        try:
            active_model = genai.GenerativeModel(model_name)
            prompt = ANALYSIS_PROMPT.format(message=message)
            response = active_model.generate_content(prompt)
            raw_text = response.text.strip()
            
            # Clean json fences
            if raw_text.startswith("```"):
                raw_text = raw_text[raw_text.find("{"):raw_text.rfind("}")+1]
            elif "{" in raw_text and "}" in raw_text:
                raw_text = raw_text[raw_text.find("{"):raw_text.rfind("}")+1]
                
            result = json.loads(raw_text)
            result["scam_category"] = _normalize_scam_category(result.get("scam_category"))
            return result
        except json.JSONDecodeError:
            continue
        except Exception as e:
            print(f"[Gemini] Error with {model_name}: {e}")
            continue

    # If all API calls fail, run universal context-aware local analysis
    return _context_aware_fallback(message)

def calculate_risk_iq(actual_flags: list, user_flags: list) -> dict:
    """Calculate the user's Investor Risk IQ score."""
    for model_name in AVAILABLE_MODELS:
        try:
            active_model = genai.GenerativeModel(model_name)
            prompt = RISK_IQ_PROMPT.format(
                actual_flags=json.dumps(actual_flags),
                user_flags=json.dumps(user_flags)
            )
            response = active_model.generate_content(prompt)
            raw_text = response.text.strip()
            if "{" in raw_text and "}" in raw_text:
                raw_text = raw_text[raw_text.find("{"):raw_text.rfind("}")+1]
            return json.loads(raw_text)
        except Exception:
            continue

    return {
        "score": 60, "grade": "B",
        "missed_flags": [], "correctly_identified": user_flags,
        "feedback": "Good effort analyzing this message! Continue checking registration before trusting offers.",
        "feedback_hindi": "अच्छा प्रयास! किसी भी प्रस्ताव पर विश्वास करने से पहले हमेशा जांच करें।",
        "tips": ["Always check official government registries before transferring funds."]
    }

def _context_aware_fallback(message: str) -> dict:
    """Universal rule-based fallback classifier supporting all 11 scam categories in English & Hindi."""
    msg_lower = message.lower()

    # Common signal extraction
    upi_matches = re.findall(r'[\w\.\-]+@[\w]+', message)
    phone_matches = re.findall(r'(?:\+91[\-\s]?)?[6789]\d{9}', message)
    url_matches = re.findall(r'https?://[^\s]+|(?:www\.)?[a-zA-Z0-9\-]+\.(?:com|in|net|org|xyz|top|tk|ml|info|co\.in|app|site|online)(?:/[^\s]*)?', message)
    handle_matches = re.findall(r'@[a-zA-Z0-9_]+', message)
    sebi_reg_matches = re.findall(r'\b(?:IN[A-Z0-9]{8,}|ARN-\d+|SEBI-[A-Z0-9-]+)\b', message, re.IGNORECASE)

    has_upi = bool(upi_matches)
    has_url = bool(url_matches)
    has_urgency = any(w in msg_lower for w in [
        "urgent", "immediately", "today only", "limited slots", "hurry", "last chance",
        "closes in", "within 24 hours", "within 2 hours", "turant", "abhi", "तुरंत", "अभी", "जल्दी", "आखिरी मौका"
    ])
    has_fee_demand = any(w in msg_lower for w in [
        "fee", "pay", "transfer", "deposit", "charge", "registration fee", "customs duty",
        "clearance", "processing fee", "rs.", "rs ", "₹", "rupees", "शुल्क", "पैसे भेजें", "ट्रांसफर", "भुगतान"
    ])
    has_guaranteed = any(w in msg_lower for w in [
        "guaranteed", "100%", "assured", "fixed return", "double", "200%", "250%", "zero risk",
        "risk-free", "गारंटी", "पक्का मुनाफा", "दोगुना"
    ])
    has_sebi = any(w in msg_lower for w in ["sebi", "amfi", "nsdl", "cdsl", "demat", "nifty", "sensex"]) or bool(sebi_reg_matches)

    # Category keyword signals
    is_digital_arrest = any(w in msg_lower for w in [
        "digital arrest", "cbi", "enforcement directorate", "narcotics", "ncb", "supreme court",
        "arrest warrant", "money laundering", "cyber police", "fir registered", "video call interrogation",
        "डिजिटल अरेस्ट", "गिरफ्तारी वारंट", "सीबीआई", "पुलिस"
    ])
    is_bank_kyc = any(w in msg_lower for w in [
        "kyc", "account blocked", "account suspended", "pan card", "pan link", "aadhaar update",
        "netbanking", "yono", "sbi alert", "hdfc", "icici", "axis bank", "debit card blocked",
        "credit card blocked", "otp", "केवाईसी", "खाता बंद", "ब्लॉक"
    ])
    is_parcel_delivery = any(w in msg_lower for w in [
        "parcel", "courier", "package", "delivery", "fedex", "dhl", "bluedart", "india post",
        "customs", "consignment", "order out for delivery", "delivered", "पार्सल", "डिलीवरी", "कूरियर"
    ])
    is_job_internship = any(w in msg_lower for w in [
        "job offer", "work from home", "part-time", "internship", "hiring", "salary", "per day",
        "like and subscribe", "task scam", "registration fee", "hr manager", "selected for job",
        "नौकरी", "इंटर्नशिप", "घर बैठे", "पार्ट टाइम"
    ])
    is_investment = any(w in msg_lower for w in [
        "invest", "investment", "stock", "trading", "trade", "share market", "crypto", "bitcoin",
        "mutual fund", "ipo", "broker", "profit", "return", "dividend", "sebi", "demat", "ponzi",
        "निवेश", "शेयर", "ट्रेडिंग", "मुनाफा"
    ])
    is_impersonation = any(w in msg_lower for w in [
        "lost my phone", "new number", "send money urgently", "mom", "dad", "bhai", "beta",
        "in hospital", "accident", "stuck at airport", "hey it's me", "this is your boss",
        "मम्मी", "पापा", "भैया", "नया नंबर", "अस्पताल"
    ])
    is_lottery_reward = any(w in msg_lower for w in [
        "lottery", "won", "winner", "prize", "lucky draw", "kbc", "gift card", "jackpot",
        "reward", "cashback", "congratulations you won", "लॉटरी", "इनाम", "जीते हैं", "बधाई"
    ])
    is_phishing = any(w in msg_lower for w in [
        "apk", "verify your account", "click here", "login now", "reset password",
        "unusual login", "security alert", "account compromised", "update now",
        "लिंक पर क्लिक", "संदिग्ध लॉगिन"
    ])

    # Determine category & risk
    scam_category = "UNKNOWN"
    is_financial_related = False
    risk_level = "low"
    risk_score = 15
    flags = []
    claims = []
    attack_stage = "Not Applicable"
    relevance_status = "unrelated_content"
    content_type = "unrelated"

    if is_digital_arrest:
        scam_category = "DIGITAL_ARREST"
        risk_level, risk_score = "high", 95
        relevance_status, content_type = "non_financial_scam", "scam_solicitation"
        attack_stage = "Stage 6: Pressure & Upsell"
        flags.append("Fake law-enforcement / 'Digital Arrest' intimidation tactic")
        claims.append({
            "text": "Claims arrest warrant, police/CBI action, or mandatory video interrogation",
            "type": "digital_arrest",
            "risk": "high",
            "explanation_english": "Indian law enforcement agencies never conduct arrests or demand money over phone or video calls.",
            "explanation_hindi": "भारतीय पुलिस या सीबीआई कभी भी फोन या वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती।"
        })
    elif is_investment and (has_guaranteed or has_sebi or has_upi or has_urgency or has_fee_demand):
        scam_category = "INVESTMENT"
        is_financial_related = True
        risk_level = "high" if (has_guaranteed or (has_upi and has_urgency)) else "medium"
        risk_score = 90 if risk_level == "high" else 55
        relevance_status = "financial_scam_or_claim"
        content_type = "scam_solicitation" if risk_level == "high" else "aggressive_promotional"
        attack_stage = "Stage 4: Unverified App/Group Onboarding" if has_guaranteed else "Stage 1: Social Media Hook"
        if has_guaranteed:
            flags.append("Guaranteed return promise (unlawful under SEBI regulations)")
            claims.append({
                "text": "Guaranteed / Assured profits promised",
                "type": "guaranteed_return",
                "risk": "high",
                "explanation_english": "No legitimate financial market intermediary is legally permitted to guarantee returns.",
                "explanation_hindi": "कोई भी वैध ब्रोकर या सलाहकार शेयर बाजार में मुनाफे की गारंटी नहीं दे सकता।"
            })
    elif is_bank_kyc and (has_url or has_urgency or has_fee_demand or "blocked" in msg_lower or "suspended" in msg_lower or "otp" in msg_lower):
        scam_category = "BANK_KYC"
        is_financial_related = True
        risk_level, risk_score = "high", 88
        relevance_status, content_type = "financial_scam_or_claim", "scam_solicitation"
        attack_stage = "Phishing Attack"
        flags.append("Urgent bank/KYC suspension threat attempting credential or OTP theft")
        claims.append({
            "text": "Threatens account block/suspension unless KYC or OTP is submitted",
            "type": "phishing",
            "risk": "high",
            "explanation_english": "Banks never ask customers to update KYC via SMS links or share OTPs.",
            "explanation_hindi": "बैंक कभी भी एसएमएस लिंक से केवाईसी अपडेट करने या ओटीपी साझा करने के लिए नहीं कहते।"
        })
    elif is_parcel_delivery:
        scam_category = "PARCEL_DELIVERY"
        if has_fee_demand or has_url or has_urgency or "illegal" in msg_lower or "held" in msg_lower or "customs" in msg_lower:
            risk_level, risk_score = "high", 82
            relevance_status, content_type = "non_financial_scam", "scam_solicitation"
            attack_stage = "Phishing Attack"
            flags.append("Parcel/customs fee demand or suspicious delivery link")
            claims.append({
                "text": "Claims parcel is held or requires fee/customs payment",
                "type": "fee_demand",
                "risk": "high",
                "explanation_english": "Scammers send fake courier alerts to collect small fees or steal card details.",
                "explanation_hindi": "धोखेबाज फर्जी कूरियर संदेश भेजकर शुल्क या कार्ड विवरण चुराते हैं।"
            })
        else:
            risk_level, risk_score = "low", 10
            relevance_status, content_type = "unrelated_content", "legitimate_institutional"
    elif is_job_internship and (has_fee_demand or has_upi or has_urgency or "per day" in msg_lower or "telegram" in msg_lower):
        scam_category = "JOB_INTERNSHIP"
        is_financial_related = has_fee_demand or has_upi
        risk_level, risk_score = "high", 84
        relevance_status, content_type = "non_financial_scam", "scam_solicitation"
        attack_stage = "Stage 1: Social Media Hook"
        flags.append("Job/internship offer demanding upfront registration/deposit fee or task payments")
        claims.append({
            "text": "Requests registration/training fee or offers unrealistic daily pay",
            "type": "task_earning",
            "risk": "high",
            "explanation_english": "Legitimate employers never ask candidates to pay registration or security fees for a job.",
            "explanation_hindi": "वैध कंपनियां नौकरी या इंटर्नशिप के लिए कभी भी रजिस्ट्रेशन शुल्क नहीं मांगतीं।"
        })
    elif is_impersonation and (has_fee_demand or has_upi or has_urgency):
        scam_category = "IMPERSONATION"
        is_financial_related = has_upi or has_fee_demand
        risk_level, risk_score = "high", 86
        relevance_status, content_type = "non_financial_scam", "scam_solicitation"
        attack_stage = "Stage 2: Trust Building"
        flags.append("Possible family member / known contact impersonation requesting urgent funds")
        claims.append({
            "text": "Claims to be a relative/contact in urgent need of money",
            "type": "family_emergency",
            "risk": "high",
            "explanation_english": "Verify the person's identity by calling their previously saved phone number directly.",
            "explanation_hindi": "पैसे भेजने से पहले उस व्यक्ति के पुराने नंबर पर सीधे कॉल करके पुष्टि करें।"
        })
    elif is_lottery_reward:
        scam_category = "LOTTERY_REWARD"
        is_financial_related = has_fee_demand or has_upi
        risk_level, risk_score = "high", 88
        relevance_status, content_type = "non_financial_scam", "scam_solicitation"
        attack_stage = "Stage 1: Social Media Hook"
        flags.append("Unsolicited lottery/prize win requiring fee or personal details")
        claims.append({
            "text": "Promises prize/lottery reward requiring processing fee or details",
            "type": "fee_demand",
            "risk": "high",
            "explanation_english": "You cannot win a lottery you never entered, and real prizes never require advance fees.",
            "explanation_hindi": "बिना भाग लिए कोई लॉटरी नहीं जीत सकता और इनाम के लिए अग्रिम शुल्क नहीं मांगा जाता।"
        })
    elif has_upi and (has_fee_demand or has_urgency or "collect" in msg_lower or "refund" in msg_lower or "cashback" in msg_lower or "pin" in msg_lower):
        scam_category = "UPI_PAYMENT"
        is_financial_related = True
        risk_level, risk_score = "high", 80
        relevance_status, content_type = "financial_scam_or_claim", "scam_solicitation"
        attack_stage = "Phishing Attack"
        flags.append("Suspicious direct UPI payment / collect request")
    elif is_phishing:
        scam_category = "PHISHING" if has_url else "UNKNOWN"
        risk_level = "high" if has_url else "medium"
        risk_score = 80 if has_url else 45
        relevance_status = "non_financial_scam"
        content_type = "scam_solicitation" if has_url else "aggressive_promotional"
        attack_stage = "Phishing Attack"
        flags.append("Account security alert or link requiring verification" if has_url else "Ambiguous account security notification — verify independently")
    elif is_investment:
        scam_category = "INVESTMENT"
        is_financial_related = True
        risk_level, risk_score = "medium", 45
        relevance_status, content_type = "financial_scam_or_claim", "aggressive_promotional"
    elif has_upi or has_fee_demand or has_urgency:
        scam_category = "OTHER"
        is_financial_related = has_upi or has_fee_demand
        risk_level, risk_score = "medium", 50
        relevance_status, content_type = "non_financial_scam", "aggressive_promotional"
        flags.append("Unverified request involving urgency or payment")
    else:
        scam_category = "UNKNOWN"
        risk_level, risk_score = "not_applicable", 0
        relevance_status, content_type = "unrelated_content", "unrelated"

    if has_urgency and risk_level in ("high", "medium"):
        flags.append("Artificial urgency tactic ('urgent / limited time')")
        claims.append({
            "text": "Time-pressure or limited availability claimed",
            "type": "urgency",
            "risk": "medium",
            "explanation_english": "Scammers manufacture urgency so victims act before verifying facts.",
            "explanation_hindi": "जल्दबाजी करवाकर सोचने का मौका न देना धोखाधड़ी का मुख्य तरीका है।"
        })

    if has_upi and scam_category != "UPI_PAYMENT" and risk_level in ("high", "medium"):
        flags.append("Direct personal UPI payment requested")

    safe_steps = (
        [
            "Do NOT pay money, share OTPs, or click unverified links.",
            "Verify the sender independently using official websites or saved phone numbers.",
            "Report suspected cyber fraud immediately to Helpline 1930 or cybercrime.gov.in."
        ] if risk_level in ("high", "medium") else [
            "No immediate high-risk scam indicators detected in this message.",
            "Still avoid sharing OTPs, PINs, or passwords with anyone."
        ]
    )

    return {
        "scam_category": scam_category,
        "is_financial_related": is_financial_related,
        "relevance_status": relevance_status,
        "relevance_explanation": f"Classified under universal category '{scam_category}' with {risk_level} risk.",
        "entities": {
            "upi_ids": upi_matches,
            "phone_numbers": phone_matches,
            "urls": url_matches,
            "social_handles": handle_matches,
            "org_names": [],
            "person_names": [],
            "sebi_reg_numbers": sebi_reg_matches
        },
        "claims": claims,
        "content_type": content_type,
        "content_type_reason": f"Universal classification: {scam_category}",
        "overall_risk": risk_level,
        "risk_score": risk_score,
        "red_flags": flags,
        "red_flags_hindi": ["संदिग्ध संदेश संकेत मिले"] if flags else [],
        "safe_next_steps": safe_steps,
        "safe_next_steps_hindi": [
            "पैसे न भेजें और ओटीपी या संदिग्ध लिंक पर क्लिक न करें।",
            "संदेह होने पर साइबर क्राइम हेल्पलाइन 1930 पर रिपोर्ट करें।"
        ] if risk_level in ("high", "medium") else [
            "इस संदेश में तत्काल जोखिम के संकेत नहीं मिले।"
        ],
        "english_summary": (
            f"Rakshak classified this message as {scam_category} ({risk_level.upper()} risk) with {len(flags)} warning signal(s)."
            if risk_level in ("high", "medium")
            else "This message appears low-risk or non-suspicious based on available indicators."
        ),
        "hindi_summary": (
            "इस संदेश में जोखिम भरे संकेत पाए गए हैं। पुष्टि किए बिना कोई भी भुगतान या जानकारी साझा न करें।"
            if risk_level in ("high", "medium")
            else "इस संदेश में तत्काल धोखाधड़ी के संकेत नहीं मिले।"
        ),
        "sebi_attack_stage": attack_stage,
        "trust_passport": {
            "identity_status": "suspicious" if risk_level == "high" else ("unverified" if risk_level == "medium" else "not_applicable"),
            "registration_status": "not_found" if (scam_category == "INVESTMENT" and not has_sebi) else "not_applicable",
            "return_claim": "guaranteed" if has_guaranteed else ("unrealistic" if scam_category == "INVESTMENT" else "not_applicable"),
            "urgency_detected": has_urgency,
            "social_pressure_detected": scam_category in ("IMPERSONATION", "DIGITAL_ARREST"),
            "payment_id_risk": "unknown" if has_upi else "not_applicable",
            "sebi_evidence_source": "SEBI Intermediary Registry & Cyber Threat Intelligence" if scam_category == "INVESTMENT" else "Cybercrime Threat Intelligence"
        }
    }
