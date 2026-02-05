import joblib

model = joblib.load("models/scam_model.pkl")
tfidf = joblib.load("models/tfidf_vectorizer.pkl")


def predict_confidence(text):

    vector = tfidf.transform([text])
    prob = model.predict_proba(vector)[0]

    return float(prob[1])
