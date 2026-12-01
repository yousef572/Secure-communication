from streamlit_autorefresh import st_autorefresh
import streamlit as st
import pandas as pd
import json
from pathlib import Path


st.set_page_config(
    page_title="SecureLink Dashboard",
    page_icon="🔐",
    layout="wide"
)
st_autorefresh(
    interval=3000,
    key="securelink_refresh"
)

LOG_FILE = Path(__file__).with_name("securelink_logs.jsonl")


st.title("🔐 SecureLink Security Dashboard")

st.caption("Secure Communication Monitoring System")


def load_events():

    if not LOG_FILE.exists():
        return pd.DataFrame(
            columns=["timestamp", "event", "status", "details"]
        )

    events = []

    with open(LOG_FILE, "r", encoding="utf-8") as file:

        for line in file:

            try:
                events.append(json.loads(line))

            except json.JSONDecodeError:
                continue

    return pd.DataFrame(events)


df = load_events()


if df.empty:

    st.info("No security events recorded yet.")

else:

    total_events = len(df)

    accepted = len(
        df[df["status"] == "accepted"]
    )

    rejected = len(
        df[df["status"] == "rejected"]
    )

    replay_attacks = len(
        df[df["event"] == "replay_detected"]
    )

    tampering_attacks = len(
        df[df["event"] == "tampering_detected"]
    )


    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Events", total_events)

    col2.metric("Accepted", accepted)

    col3.metric("Rejected", rejected)

    col4.metric("Replay Attacks", replay_attacks)

    col5.metric("Tampering Attacks", tampering_attacks)


    st.divider()

    st.subheader("📊 Event Statistics")

    chart_data = pd.DataFrame({
        "Category": [
            "Accepted",
            "Rejected",
            "Replay",
            "Tampering"
        ],
        "Count": [
            accepted,
            rejected,
            replay_attacks,
            tampering_attacks
        ]
    })

    st.bar_chart(
        chart_data.set_index("Category")
    )


    st.divider()

    st.subheader("📋 Security Event Logs")

    st.dataframe(
        df.sort_values(
            "timestamp",
            ascending=False
        ),
        use_container_width=True
    )


    st.divider()

    if replay_attacks > 0 or tampering_attacks > 0:

        st.error("Security threats detected!")

    else:

        st.success("No recorded attacks detected.")
