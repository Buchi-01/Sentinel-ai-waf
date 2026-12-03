"""
dashboard/streamlit_app.py

Live operational dashboard reading directly from the SQLite request log.
Run with:
    streamlit run dashboard/streamlit_app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

import pandas as pd
import plotly.express as px
import streamlit as st

from configs.config_loader import get_config
from storage.database import get_database

st.set_page_config(page_title="SentinelAI-WAF Dashboard", layout="wide")

cfg = get_config().data


@st.cache_data(ttl=cfg.dashboard.refresh_seconds)
def load_logs(limit: int) -> pd.DataFrame:
    db = get_database()
    rows = db.fetch_recent_logs(limit=limit)
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame([dict(r) for r in rows])
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df


def main() -> None:
    st.title("🛡️ SentinelAI-WAF — Live Threat Dashboard")

    df = load_logs(cfg.dashboard.max_rows_displayed)

    if df.empty:
        st.info("No traffic logged yet. Send some requests through the API "
                 "(see the attack replay simulator in tests/ or curl the demo endpoints) "
                 "and refresh this page.")
        return

    # -- top metrics ---------------------------------------------------
    col1, col2, col3, col4 = st.columns(4)
    total = len(df)
    blocked = int((df["decision"] == "block").sum())
    captcha = int((df["decision"] == "captcha").sum())
    now = pd.Timestamp.now(tz="UTC")
    last_minute = df[df["timestamp"] >= (now - pd.Timedelta(minutes=1))]

    col1.metric("Total Requests (window)", total)
    col2.metric("Requests / Minute", len(last_minute))
    col3.metric("Blocked", blocked)
    col4.metric("CAPTCHA Challenged", captcha)

    st.divider()

    # -- attack categories & decision breakdown -------------------------
    left, right = st.columns(2)
    with left:
        st.subheader("Attack Categories")
        class_counts = df["predicted_class"].value_counts().reset_index()
        class_counts.columns = ["class", "count"]
        fig = px.bar(class_counts, x="class", y="count", color="class")
        st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Decision Breakdown")
        decision_counts = df["decision"].value_counts().reset_index()
        decision_counts.columns = ["decision", "count"]
        fig = px.pie(decision_counts, names="decision", values="count", hole=0.45)
        st.plotly_chart(fig, use_container_width=True)

    # -- threat score distribution + ML confidence -----------------------
    left2, right2 = st.columns(2)
    with left2:
        st.subheader("Threat Score Distribution")
        fig = px.histogram(df, x="threat_score", nbins=25)
        st.plotly_chart(fig, use_container_width=True)

    with right2:
        st.subheader("ML Confidence Distribution")
        fig = px.histogram(df, x="confidence", nbins=25, color="predicted_class")
        st.plotly_chart(fig, use_container_width=True)

    # -- detection timeline ------------------------------------------------
    st.subheader("Detection Timeline")
    timeline = df.set_index("timestamp").resample("1min").size().reset_index(name="requests")
    fig = px.line(timeline, x="timestamp", y="requests")
    st.plotly_chart(fig, use_container_width=True)

    # -- top attacked endpoints -------------------------------------------
    st.subheader("Top Attacked Endpoints")
    attacked = df[df["decision"] != "allow"]
    if not attacked.empty:
        top_endpoints = attacked["path"].value_counts().head(10).reset_index()
        top_endpoints.columns = ["path", "count"]
        st.dataframe(top_endpoints, use_container_width=True)
    else:
        st.write("No non-benign traffic recorded yet.")

    # -- blocked / high-reputation IPs -------------------------------------
    st.subheader("Recently Flagged Source IPs")
    flagged = (
        df[df["decision"].isin(["captcha", "block"])]
        .groupby("client_ip")
        .agg(events=("id", "count"), max_threat_score=("threat_score", "max"))
        .reset_index()
        .sort_values("events", ascending=False)
        .head(15)
    )
    st.dataframe(flagged, use_container_width=True)

    # -- geographic placeholder --------------------------------------------
    st.subheader("Geographic Distribution (placeholder)")
    st.caption("Live GeoIP lookups require an external API/DB not bundled with this project. "
               "Wire up MaxMind GeoLite2 or an IP-geolocation API in intelligence/ip_reputation.py "
               "to populate this with real coordinates.")
    st.map(pd.DataFrame({"lat": [20.0], "lon": [0.0]}), zoom=0.3)

    # -- raw log table + export ---------------------------------------------
    st.subheader("Raw Request Log")
    st.dataframe(df, use_container_width=True, height=350)

    csv_bytes = df.to_csv(index=False).encode("utf-8")
    st.download_button("⬇️ Export visible logs to CSV", data=csv_bytes,
                        file_name="sentinel_logs_export.csv", mime="text/csv")


if __name__ == "__main__":
    main()
