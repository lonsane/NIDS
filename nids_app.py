import streamlit as st
import pandas as pd
import joblib

# Load saved files
model = joblib.load("rf_model.pkl")          # or dt_model.pkl / xgb_model.pkl
scaler = joblib.load("scaler.pkl")
numeric_cols = joblib.load("numeric_cols.pkl")
onehot_cols = joblib.load("onehot_cols.pkl")
top_services = joblib.load("top_services.pkl")

# Detection Function
def detect_attack(model, input_data, scaler, numeric_cols, onehot_cols, top_services):
    if isinstance(input_data, dict):
        input_df = pd.DataFrame([input_data])
    else:
        input_df = input_data.copy()

    input_df["service_mod"] = input_df["service"].where(
        input_df["service"].isin(top_services), other="other"
    )

    cat_cols_mod = ["protocol_type", "service_mod", "flag"]
    input_cat = pd.get_dummies(input_df[cat_cols_mod], prefix=cat_cols_mod)

    # Match one-hot columns
    for col in onehot_cols:
        if col not in input_cat.columns:
            input_cat[col] = 0
    input_cat = input_cat[onehot_cols]

    # Numeric features
    input_num = input_df[numeric_cols].apply(pd.to_numeric, errors="coerce").fillna(0)
    input_num = pd.DataFrame(scaler.transform(input_num), columns=numeric_cols)

    X_final = pd.concat([input_num.reset_index(drop=True), input_cat.reset_index(drop=True)], axis=1)
    pred = model.predict(X_final)
    return "Normal" if pred[0] == 0 else "Malicious Attack"


# ================= STREAMLIT APP ==================
st.set_page_config(page_title="Network Intrusion Detection", layout="centered")
st.title("🛡️ Network Intrusion Detection System (NIDS)")
st.write("Detect whether a connection is **Normal** or **Malicious** using ML algorithms.")

st.sidebar.header("🔧 Input Network Parameters")

protocol_type = st.sidebar.selectbox("Protocol Type", ["tcp", "udp", "icmp"])
service = st.sidebar.text_input("Service", "http")
flag = st.sidebar.selectbox("Flag", ["SF", "S0", "REJ", "RSTO", "RSTR", "OTH"])

src_bytes = st.sidebar.number_input("Source Bytes", 0, 100000, 100)
dst_bytes = st.sidebar.number_input("Destination Bytes", 0, 100000, 200)
duration = st.sidebar.number_input("Duration", 0, 10000, 0)
count = st.sidebar.number_input("Count", 0, 100, 5)
srv_count = st.sidebar.number_input("Service Count", 0, 100, 5)
same_srv_rate = st.sidebar.slider("Same Service Rate", 0.0, 1.0, 1.0)

# Input dictionary
input_data = {
    "duration": duration,
    "protocol_type": protocol_type,
    "service": service,
    "flag": flag,
    "src_bytes": src_bytes,
    "dst_bytes": dst_bytes,
    "land": 0,
    "wrong_fragment": 0,
    "urgent": 0,
    "hot": 0,
    "num_failed_logins": 0,
    "logged_in": 1,
    "num_compromised": 0,
    "root_shell": 0,
    "su_attempted": 0,
    "num_root": 0,
    "num_file_creations": 0,
    "num_shells": 0,
    "num_access_files": 0,
    "num_outbound_cmds": 0,
    "is_host_login": 0,
    "is_guest_login": 0,
    "count": count,
    "srv_count": srv_count,
    "serror_rate": 0.0,
    "srv_serror_rate": 0.0,
    "rerror_rate": 0.0,
    "srv_rerror_rate": 0.0,
    "same_srv_rate": same_srv_rate,
    "diff_srv_rate": 0.0,
    "srv_diff_host_rate": 0.0,
    "dst_host_count": 9,
    "dst_host_srv_count": 9,
    "dst_host_same_srv_rate": 1.0,
    "dst_host_diff_srv_rate": 0.0,
    "dst_host_same_src_port_rate": 1.0,
    "dst_host_srv_diff_host_rate": 0.0,
    "dst_host_serror_rate": 0.0,
    "dst_host_srv_serror_rate": 0.0,
    "dst_host_rerror_rate": 0.0,
    "dst_host_srv_rerror_rate": 0.0
}

if st.button("🔍 Detect Attack"):
    result = detect_attack(model, input_data, scaler, numeric_cols, onehot_cols, top_services)
    if result == "Normal":
        st.success("✅ Normal Connection — No Intrusion Detected.")
    else:
        st.error("🚨 Malicious Attack Detected!")
