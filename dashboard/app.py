"""ThreatLens dashboard v2: overview, alert explorer, investigation view, live analysis."""
import json
import os
import time

import altair as alt
import pandas as pd
import requests
import streamlit as st

API_URL = os.getenv("THREATLENS_API", "http://localhost:8000")
API_KEY = os.getenv("THREATLENS_API_KEY", "dev-key")
SEV = ["critical", "high", "medium", "low"]
COLOR = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#22c55e"}
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
SCALE = alt.Scale(domain=SEV, range=[COLOR[s] for s in SEV])

st.set_page_config(page_title="ThreatLens", page_icon="🛡️", layout="wide")
st.markdown("""<style>
.hero{padding:20px 26px;border-radius:14px;margin-bottom:14px;border:1px solid #2a3142;
 background:linear-gradient(120deg,#1e1b4b 0%,#131826 60%,#0b0f19 100%)}
.hero h1{margin:0;font-size:2rem}.hero p{margin:4px 0 0;color:#9ca3af}
[data-testid="stMetric"]{background:#131826;border:1px solid #2a3142;border-radius:12px;padding:14px 18px}
.badge{padding:3px 12px;border-radius:999px;font-weight:600;color:#0b0f19}
</style>""", unsafe_allow_html=True)
st.markdown('<div class="hero"><h1>🛡️ ThreatLens</h1><p>Explainable threat detection for network traffic '
            'and Linux authentication logs</p></div>', unsafe_allow_html=True)


@st.cache_data(ttl=5, show_spinner=False)
def api_get(path, **params):
    r = requests.get(f"{API_URL}{path}", headers={"X-API-Key": API_KEY}, params=params, timeout=10)
    r.raise_for_status()
    return r.json()


def api_post(path, body):
    r = requests.post(f"{API_URL}{path}", json=body, headers={"X-API-Key": API_KEY}, timeout=180)
    r.raise_for_status()
    return r.json()


try:
    df = pd.DataFrame(api_get("/alerts", limit=5000))
except requests.RequestException as e:
    st.error(f"Cannot reach the ThreatLens API at {API_URL}. Is terminal 1 running? ({e})")
    st.stop()

# ---------------------------------------------------------------- sidebar
with st.sidebar:
    st.header("Filters")
    auto = st.toggle("Auto-refresh (10s)")
    if df.empty:
        st.info("No alerts yet.")
    else:
        df["t"] = pd.to_datetime(df["event_time"], errors="coerce")
        df["sev_rank"] = df["severity"].map({s: i for i, s in enumerate(SEV)})
        hours = {"All time": None, "Last 1 hour": 1, "Last 6 hours": 6, "Last 24 hours": 24, "Last 3 days": 72}
        win = st.selectbox("Time window", list(hours))
        sev = st.multiselect("Severity", SEV, default=SEV)
        src = st.multiselect("Source", sorted(df["source"].unique()), default=sorted(df["source"].unique()))
        types = st.multiselect("Attack type", sorted(df["attack_type"].unique()))
        who = st.text_input("Search entity (IP / user)")

view = df
if not df.empty:
    view = df[df["severity"].isin(sev) & df["source"].isin(src)]
    if hours[win]:
        view = view[view["t"] >= df["t"].max() - pd.Timedelta(hours=hours[win])]
    if types:
        view = view[view["attack_type"].isin(types)]
    if who:
        view = view[view["entity"].str.contains(who, case=False, na=False)]

tab_over, tab_alerts, tab_inv, tab_an = st.tabs(["📊 Overview", "🚨 Alerts", "🔍 Investigate", "⚡ Analyze data"])

# --------------------------------------------------------------- overview
with tab_over:
    if view.empty:
        st.info("No alerts match the filters. Load demo data with `python scripts/simulate.py`.")
    else:
        k = st.columns(5)
        k[0].metric("Alerts", len(view))
        k[1].metric("🔴 Critical", int((view["severity"] == "critical").sum()))
        k[2].metric("🟠 High", int((view["severity"] == "high").sum()))
        k[3].metric("Entities involved", view["entity"].nunique())
        k[4].metric("Events behind alerts", int(view["count"].sum()))

        a, b = st.columns([3, 2])
        with a:
            st.subheader("Alerts over time")
            tl = view.assign(hour=view["t"].dt.floor("h"))
            st.altair_chart(alt.Chart(tl).mark_bar().encode(
                x=alt.X("hour:T", title=None), y=alt.Y("count():Q", title="alerts"),
                color=alt.Color("severity:N", scale=SCALE, legend=alt.Legend(orient="bottom")),
                tooltip=["hour:T", "severity:N", "count():Q"]).properties(height=280), use_container_width=True)
        with b:
            st.subheader("Severity mix")
            st.altair_chart(alt.Chart(view).mark_arc(innerRadius=70).encode(
                theta="count():Q", color=alt.Color("severity:N", scale=SCALE, legend=alt.Legend(orient="bottom")),
                tooltip=["severity:N", "count():Q"]).properties(height=280), use_container_width=True)

        c, d = st.columns(2)
        with c:
            st.subheader("Attack types")
            st.altair_chart(alt.Chart(view).mark_bar(color="#6366f1").encode(
                x=alt.X("count():Q", title="alerts"), y=alt.Y("attack_type:N", sort="-x", title=None),
                tooltip=["attack_type:N", "count():Q"]).properties(height=300), use_container_width=True)
        with d:
            st.subheader("Top attackers / entities")
            top = view.groupby("entity").agg(alerts=("id", "count"), events=("count", "sum"),
                                              worst=("sev_rank", "min")).reset_index()
            top["worst"] = top["worst"].map(lambda i: SEV[int(i)])
            top = top.sort_values("events", ascending=False).head(10)
            st.altair_chart(alt.Chart(top).mark_bar().encode(
                x=alt.X("events:Q", title="events"), y=alt.Y("entity:N", sort="-x", title=None),
                color=alt.Color("worst:N", scale=SCALE, legend=None),
                tooltip=["entity", "alerts", "events", "worst"]).properties(height=300), use_container_width=True)

        e, f = st.columns(2)
        with e:
            st.subheader("MITRE ATT&CK techniques seen")
            m = view[view["technique_id"].notna()].fillna({"technique_name": ""})
            st.dataframe(m.groupby(["technique_id", "technique_name"]).size().rename("alerts")
                         .reset_index().sort_values("alerts", ascending=False), hide_index=True)
        with f:
            st.subheader("Which detector caught it?")
            det = view["detector"].str.split(",").explode().str.strip().value_counts().rename("alerts")
            st.dataframe(det.reset_index().rename(columns={"detector": "detector"}), hide_index=True)

# ----------------------------------------------------------------- alerts
with tab_alerts:
    if view.empty:
        st.info("Nothing to show.")
    else:
        t = view.sort_values(["sev_rank", "t"], ascending=[True, False]).copy()
        t["severity"] = t["severity"].map(lambda s: f"{ICON[s]} {s}")
        cols = ["id", "event_time", "severity", "source", "attack_type", "entity", "count", "score",
                "technique_id", "detector"]
        st.caption(f"{len(t)} alerts. Click a column header to sort.")
        st.dataframe(t[cols], hide_index=True, height=520,
                     column_config={"score": st.column_config.ProgressColumn("score", min_value=0, max_value=1, format="%.2f")})
        st.download_button("⬇️ Export CSV", t[cols].to_csv(index=False), "threatlens_alerts.csv", "text/csv")

# ------------------------------------------------------------ investigate
with tab_inv:
    if view.empty:
        st.info("Nothing to investigate.")
    else:
        ordered = view.sort_values(["sev_rank", "t"], ascending=[True, False])
        label = {r.id: f"#{r.id} · {r.severity} · {r.attack_type} · {r.entity}" for r in ordered.itertuples()}
        pick = st.selectbox("Choose an alert", list(label), format_func=label.get)
        al = api_get(f"/alerts/{pick}")
        st.markdown(f'<span class="badge" style="background:{COLOR[al["severity"]]}">{al["severity"].upper()}</span> '
                    f'&nbsp; **{al["attack_type"]}** from `{al["entity"]}`', unsafe_allow_html=True)
        i = st.columns(4)
        i[0].metric("Source", al["source"])
        i[1].metric("Events", al["count"])
        i[2].metric("Score", f'{al["score"]:.2f}')
        i[3].metric("MITRE", al["technique_id"] or "n/a")
        st.subheader("Why was this flagged?")
        st.info(al["explanation"])
        st.caption(f"Detectors: {al['detector']} · Time: {al['event_time']}")
        feats = al["details"].get("top_features")
        if feats:
            d = pd.DataFrame(feats).assign(deviation=lambda x: x["robust_z"].abs())
            l, r = st.columns([2, 3])
            l.altair_chart(alt.Chart(d).mark_bar(color="#6366f1").encode(
                x=alt.X("deviation:Q", title="deviation from normal"), y=alt.Y("feature:N", sort="-x", title=None))
                .properties(height=180), use_container_width=True)
            r.dataframe(d.drop(columns="deviation"), hide_index=True)
        st.subheader(f"Everything else from `{al['entity']}`")
        same = view[(view["entity"] == al["entity"]) & (view["id"] != pick)]
        st.dataframe(same[["id", "event_time", "severity", "attack_type", "count"]], hide_index=True)
        with st.expander("Raw alert JSON"):
            st.json(al)

# ---------------------------------------------------------------- analyze
with tab_an:
    st.caption("Send your own data through the detection engine. Only analyze systems you own or are authorised to test.")
    l, r = st.columns(2)
    with l:
        st.subheader("Linux auth log")
        txt = st.text_area("Paste auth.log lines", height=220, placeholder="Dec 10 14:02:11 web01 sshd[1234]: Failed password for root from 203.0.113.9 port 51234 ssh2")
        if st.button("Analyze auth log") and txt.strip():
            try:
                res = api_post("/analyze/auth", {"lines": txt.splitlines()})
                st.success(f"{res['lines_analyzed']} lines analyzed → {res['alerts_created']} alerts")
                st.cache_data.clear()
            except requests.RequestException as e:
                st.error(str(e))
    with r:
        st.subheader("Network flows (CSV)")
        up = st.file_uploader("Upload a CICFlowMeter-style CSV", type="csv")
        if up is not None and st.button("Analyze flows"):
            try:
                flows = pd.read_csv(up, encoding="latin1").head(20000)
                res = api_post("/analyze/flows", {"flows": json.loads(flows.to_json(orient="records"))})
                st.success(f"{res['flows_analyzed']} flows analyzed → {res['alerts_created']} alerts")
                st.cache_data.clear()
            except requests.RequestException as e:
                st.error(str(e))
    st.caption("After analyzing, switch to another tab or refresh to see the new alerts.")

if auto:
    time.sleep(10)
    st.cache_data.clear()
    st.rerun()