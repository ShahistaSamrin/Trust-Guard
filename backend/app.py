from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import os
import re
from urllib.parse import urlparse

# Your existing feature extraction function
from ml.feature_extraction import extract_features


# ============================================================
# FLASK CONFIGURATION
# ============================================================

app = Flask(__name__)

# Allow React frontend to communicate with Flask
CORS(app)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR,
    "ml",
    "model.pkl"
)


# ============================================================
# LOAD MACHINE LEARNING MODEL
# ============================================================

try:

    model = joblib.load(MODEL_PATH)

    print("========================================")
    print("Trust Guard")
    print("========================================")
    print("Machine Learning model loaded successfully.")
    print("Model:", type(model).__name__)
    print("Model path:", MODEL_PATH)

    if hasattr(model, "classes_"):
        print("Classes:", model.classes_)

    if hasattr(model, "n_estimators"):
        print("Number of trees:", model.n_estimators)

    print("========================================")

except Exception as error:

    model = None

    print("ERROR: Could not load machine learning model.")
    print("Reason:", error)


# ============================================================
# SUSPICIOUS KEYWORDS
# ============================================================

SUSPICIOUS_KEYWORDS = [

    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "password",
    "passwd",
    "account",
    "secure",
    "security",
    "update",
    "confirm",
    "confirmation",
    "bank",
    "banking",
    "payment",
    "wallet",
    "credential",
    "credentials",
    "unlock",
    "suspended",
    "recover",
    "recovery",
    "authenticate",
    "authentication",
    "otp",
    "billing",
    "invoice",
    "reset",
    "webmail"

]


# ============================================================
# HELPER: CHECK IP ADDRESS
# ============================================================

def is_ip_address(hostname):

    if not hostname:
        return False

    # IPv4 check
    ipv4_pattern = (
        r"^(?:\d{1,3}\.){3}\d{1,3}$"
    )

    if re.match(ipv4_pattern, hostname):

        try:

            parts = hostname.split(".")

            return all(
                0 <= int(part) <= 255
                for part in parts
            )

        except ValueError:

            return False

    return False


# ============================================================
# URL RULE ANALYSIS
# ============================================================

def analyze_url(url):

    reasons = []

    rule_score = 0

    parsed = urlparse(url)

    scheme = parsed.scheme.lower()

    hostname = parsed.hostname or ""

    path = parsed.path.lower()

    query = parsed.query.lower()

    full_url = url.lower()


    # --------------------------------------------------------
    # RULE 1: HTTPS
    # --------------------------------------------------------

    if scheme != "https":

        rule_score += 15

        reasons.append(
            "URL does not use HTTPS"
        )


    # --------------------------------------------------------
    # RULE 2: IP ADDRESS
    # --------------------------------------------------------

    if is_ip_address(hostname):

        rule_score += 25

        reasons.append(
            "URL uses an IP address instead of a domain"
        )


    # --------------------------------------------------------
    # RULE 3: @ SYMBOL
    # --------------------------------------------------------

    if "@" in url:

        rule_score += 20

        reasons.append(
            "URL contains an @ symbol that may hide the destination"
        )


    # --------------------------------------------------------
    # RULE 4: SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    found_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:

        if keyword in full_url:

            found_keywords.append(keyword)


    if found_keywords:

        # Maximum contribution from keywords = 30
        keyword_score = min(
            len(found_keywords) * 10,
            30
        )

        rule_score += keyword_score

        reasons.append(
            "Contains suspicious keywords: "
            + ", ".join(found_keywords[:6])
        )


    # --------------------------------------------------------
    # RULE 5: VERY LONG URL
    # --------------------------------------------------------

    if len(url) > 120:

        rule_score += 10

        reasons.append(
            "URL is unusually long"
        )


    # --------------------------------------------------------
    # RULE 6: MANY SUBDOMAINS
    # --------------------------------------------------------

    if hostname:

        domain_parts = hostname.split(".")

        if len(domain_parts) >= 4:

            rule_score += 10

            reasons.append(
                "URL contains an unusually large number of subdomains"
            )


    # --------------------------------------------------------
    # RULE 7: SUSPICIOUS URL CHARACTERS
    # --------------------------------------------------------

    suspicious_characters = 0

    for character in ["%", "{", "}", "[", "]"]:

        if character in url:

            suspicious_characters += 1


    if suspicious_characters >= 2:

        rule_score += 5

        reasons.append(
            "URL contains unusual encoded or special characters"
        )


    # --------------------------------------------------------
    # RULE 8: REDIRECT PARAMETERS
    # --------------------------------------------------------

    redirect_words = [

        "redirect=",
        "url=",
        "next=",
        "return=",
        "returnurl=",
        "continue="

    ]

    found_redirect = False

    for word in redirect_words:

        if word in query:

            found_redirect = True
            break


    if found_redirect:

        rule_score += 10

        reasons.append(
            "URL contains a redirect parameter"
        )


    # --------------------------------------------------------
    # LIMIT SCORE
    # --------------------------------------------------------

    rule_score = min(
        rule_score,
        100
    )


    return rule_score, reasons


# ============================================================
# MACHINE LEARNING PREDICTION
# ============================================================

def get_ml_prediction(url):

    if model is None:

        return None, None


    try:

        # Extract exactly the features used by the trained model
        features = extract_features(url)

        # Model expects a 2D input
        prediction = model.predict(
            [features]
        )[0]


        probability = None


        # Random Forest supports predict_proba
        if hasattr(model, "predict_proba"):

            probabilities = model.predict_proba(
                [features]
            )[0]


            # Find probability belonging to class 1
            if hasattr(model, "classes_"):

                classes = list(
                    model.classes_
                )

                if 1 in classes:

                    malicious_index = classes.index(1)

                    probability = float(
                        probabilities[
                            malicious_index
                        ]
                    )

                else:

                    probability = float(
                        max(probabilities)
                    )

            else:

                probability = float(
                    probabilities[-1]
                )


        return int(prediction), probability


    except Exception as error:

        print(
            "ML prediction error:",
            error
        )

        return None, None


# ============================================================
# MAIN URL PREDICTION
# ============================================================

def predict_url(url):

    # --------------------------------------------------------
    # RULE ANALYSIS
    # --------------------------------------------------------

    rule_score, reasons = analyze_url(
        url
    )


    # --------------------------------------------------------
    # MACHINE LEARNING
    # --------------------------------------------------------

    ml_prediction, ml_probability = get_ml_prediction(
        url
    )


    # --------------------------------------------------------
    # DEFAULT VALUES
    # --------------------------------------------------------

    final_score = rule_score

    status = "SAFE"


    # --------------------------------------------------------
    # COMBINE RULE + ML
    # --------------------------------------------------------

    if ml_prediction is not None:

        if ml_probability is None:

            ml_score = (
                100
                if ml_prediction == 1
                else 0
            )

        else:

            ml_score = (
                ml_probability * 100
            )


        # Rules are given more weight because
        # they provide explainable security indicators.
        final_score = round(

            (rule_score * 0.80)
            +
            (ml_score * 0.20)

        )


    # --------------------------------------------------------
    # CLASSIFICATION
    # --------------------------------------------------------

    if final_score >= 70:

        status = "MALICIOUS"

    elif final_score >= 30:

        status = "SUSPICIOUS"

    else:

        status = "SAFE"


    # --------------------------------------------------------
    # SAFE RESULT CLEANUP
    # --------------------------------------------------------
    #
    # If the final classification is SAFE,
    # show a clean 0/100 risk score.
    #
    # This prevents results such as:
    #
    # SAFE - 12/100
    #
    # --------------------------------------------------------

    if status == "SAFE":

        final_score = 0

        reasons = [
            "No major suspicious characteristics detected"
        ]


    # --------------------------------------------------------
    # ML EXPLANATION
    # --------------------------------------------------------

    elif status == "SUSPICIOUS":

        reasons.append(
            "Machine learning model detected suspicious URL characteristics"
        )


    elif status == "MALICIOUS":

        reasons.append(
            "Machine learning model detected malicious URL characteristics"
        )


    # --------------------------------------------------------
    # REMOVE DUPLICATE REASONS
    # --------------------------------------------------------

    cleaned_reasons = []

    for reason in reasons:

        if reason not in cleaned_reasons:

            cleaned_reasons.append(
                reason
            )


    # --------------------------------------------------------
    # RETURN RESULT
    # --------------------------------------------------------

    return {

        "url": url,

        "status": status,

        "risk_score": int(
            final_score
        ),

        "score": int(
            final_score
        ),

        "reasons": cleaned_reasons,

        "detection_details": cleaned_reasons,

        "ml_prediction": ml_prediction,

        "ml_probability": (
            round(
                ml_probability * 100,
                2
            )
            if ml_probability is not None
            else None
        ),

        "rule_score": int(
            rule_score
        )

    }


# ============================================================
# HOME / HEALTH ROUTE
# ============================================================

@app.route(
    "/",
    methods=["GET"]
)
def home():

    return jsonify({

        "name": "Trust Guard",

        "description": (
            "Scam Detection and Malicious URL "
            "Detection Web Application"
        ),

        "status": "running",

        "ml_model_loaded": (
            model is not None
        ),

        "endpoint": "/api/scan"

    })


# ============================================================
# SCAN API
# ============================================================

@app.route(
    "/api/scan",
    methods=["POST"]
)
def scan_url():

    try:

        # ----------------------------------------------------
        # GET REQUEST DATA
        # ----------------------------------------------------

        data = request.get_json(
            silent=True
        )


        if not data:

            return jsonify({

                "error": "Request body must contain JSON data."

            }), 400


        url = data.get(
            "url",
            ""
        )


        # ----------------------------------------------------
        # VALIDATE URL
        # ----------------------------------------------------

        if not isinstance(
            url,
            str
        ):

            return jsonify({

                "error": "URL must be a string."

            }), 400


        url = url.strip()


        if not url:

            return jsonify({

                "error": "Please enter a URL."

            }), 400


        # ----------------------------------------------------
        # ADD HTTPS/HTTP CHECK
        # ----------------------------------------------------

        if not url.startswith(
            (
                "http://",
                "https://"
            )
        ):

            return jsonify({

                "error": (
                    "Please enter a valid URL "
                    "starting with http:// or https://"
                )

            }), 400


        # ----------------------------------------------------
        # PARSE URL
        # ----------------------------------------------------

        parsed = urlparse(
            url
        )


        if not parsed.hostname:

            return jsonify({

                "error": "Invalid URL."

            }), 400


        # ----------------------------------------------------
        # RUN DETECTION
        # ----------------------------------------------------

        result = predict_url(
            url
        )


        # ----------------------------------------------------
        # LOG RESULT
        # ----------------------------------------------------

        print(
            f"[SCAN] {url} -> "
            f"{result['status']} "
            f"({result['risk_score']}/100)"
        )


        # ----------------------------------------------------
        # RETURN RESULT
        # ----------------------------------------------------

        return jsonify(
            result
        ), 200


    except Exception as error:

        print(
            "API error:",
            error
        )


        return jsonify({

            "error": (
                "An error occurred while "
                "scanning the URL."
            ),

            "details": str(
                error
            )

        }), 500


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def not_found(error):

    return jsonify({

        "error": "Endpoint not found."

    }), 404


@app.errorhandler(405)
def method_not_allowed(error):

    return jsonify({

        "error": "HTTP method not allowed."

    }), 405


# ============================================================
# RUN FLASK
# ============================================================
if __name__ == "__main__":
    import os

    port = int(os.environ.get("PORT", 5000))

    print("")
    print("========================================")
    print("          TRUST GUARD SERVER")
    print("========================================")
    print(f"Backend:  http://127.0.0.1:{port}")
    print(f"API:      http://127.0.0.1:{port}/api/scan")
    print("========================================")
    print("")

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )