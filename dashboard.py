"""IDS dashboard - the analyst's screen.  Run:  streamlit run dashboard.py"""
import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import db

st.set_page_config(page_title="IDS Dashboard", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_conn():
    return db.connect()


def load(table):
    df = pd.read_sql_query(f"SELECT * FROM {table} ORDER BY ts DESC", get_conn())
    if "ts" in df.columns and not df.empty:
        df["time"] = pd.to_datetime(df["ts"], unit="s")
    return df


st.sidebar.title("IDS Platform")
page = st.sidebar.radio("View", ["Overview", "Topology", "Alerts", "Investigate"])
if st.sidebar.button("Refresh data"):
    st.rerun()

alerts = load("alerts")
auth = load("auth_events")
net = load("net_events")

# ---- Overview ----
if page == "Overview":
    st.title("Security Overview")
    c1, c2, c3 = st.columns(3)
    c1.metric("Total alerts", len(alerts))
    c2.metric("Login attempts", len(auth))
    c3.metric("Failed logins", int((auth["result"] == "failed").sum()) if not auth.empty else 0)
    if not alerts.empty:
        by_sev = alerts["severity"].value_counts().reset_index()
        by_sev.columns = ["severity", "count"]
        st.plotly_chart(
            px.bar(by_sev, x="severity", y="count", color="severity", title="Alerts by severity"),
            use_container_width=True,
        )
    else:
        st.info("No alerts yet. Run attack.py, then engine.py, then hit Refresh.")

# ---- Topology ----
elif page == "Topology":
    st.title("Network Topology")
    st.caption("Each dot is a host, each line a connection. Red = flagged as an attacker.")
    if net.empty:
        st.info("No network traffic yet. Run: py attack.py all")
    else:
        flagged = set(alerts["src"].dropna())
        g = nx.from_pandas_edgelist(net, "src", "dst", create_using=nx.DiGraph())
        pos = nx.spring_layout(g, seed=42)

        edge_x, edge_y = [], []
        for a, b in g.edges():
            edge_x += [pos[a][0], pos[b][0], None]
            edge_y += [pos[a][1], pos[b][1], None]
        edges = go.Scatter(x=edge_x, y=edge_y, mode="lines",
                           line=dict(width=1, color="#888"), hoverinfo="none")

        nodes = go.Scatter(
            x=[pos[n][0] for n in g.nodes()],
            y=[pos[n][1] for n in g.nodes()],
            mode="markers+text",
            text=list(g.nodes()), textposition="top center",
            marker=dict(
                size=[18 + 4 * g.degree(n) for n in g.nodes()],
                color=["#d62728" if n in flagged else "#1f77b4" for n in g.nodes()],
                line=dict(width=1, color="white"),
            ),
            hoverinfo="text",
        )
        fig = go.Figure([edges, nodes])
        fig.update_layout(showlegend=False, height=550,
                          xaxis=dict(visible=False), yaxis=dict(visible=False))
        st.plotly_chart(fig, use_container_width=True)

# ---- Alerts ----
elif page == "Alerts":
    st.title("Alert Queue")
    if alerts.empty:
        st.info("No alerts yet.")
    else:
        for _, a in alerts.iterrows():
            with st.expander(f"[{a['severity'].upper()}] {a['rule']}  -  {a['src']}  -  {a['time']:%H:%M:%S}"):
                st.write(a["description"])

# ---- Investigate ----
elif page == "Investigate":
    st.title("Investigate an IP")
    ips = sorted(set(auth["src"].dropna()) | set(alerts["src"].dropna()))
    if not ips:
        st.info("No activity yet.")
    else:
        ip = st.selectbox("Source IP", ips)
        ip_alerts = alerts[alerts["src"] == ip]
        ip_auth = auth[auth["src"] == ip]
        c1, c2 = st.columns(2)
        c1.metric("Alerts", len(ip_alerts))
        c2.metric("Failed logins", len(ip_auth))
        st.subheader("Alerts from this IP")
        st.dataframe(ip_alerts[["time", "rule", "severity", "description"]], use_container_width=True)
        st.subheader("Credentials this IP tried")
        if not ip_auth.empty:
            creds = ip_auth.groupby(["username", "password"]).size().reset_index(name="attempts")
            st.dataframe(creds.sort_values("attempts", ascending=False), use_container_width=True)