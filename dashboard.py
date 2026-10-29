"""IDS dashboard - the analyst's screen.  Run:  streamlit run dashboard.py

Pages
  Overview     headline numbers, alerts over time, severity mix, top attackers, escalations, honeypot intel
  Alerts       triage queue: filter, inspect (incl. raw Snort JSON), set status
  Investigate  everything one IP (or one campaign subnet) did: alerts, credentials, ports, timeline
  Topology     who talked to whom (capped to the most active sources)

Sidebar filters (time range, sensor, engine) apply to every page.

Address classes (shared with engine.py so both use one definition):
  PLATFORM_IPS  our own VM and Azure infrastructure: hidden from attacker stats and topology
  TEST_IPS      our own attack simulations: shown, but tagged "(test)" and kept out of attacker counts
  x.x.x.0/24    a campaign subnet raised by the correlation engine: Investigate shows every member IP
"""
import ipaddress
import json
import math
import threading
from datetime import datetime

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import db
from engine import PLATFORM_IPS, TEST_IPS

st.set_page_config(page_title="IDS Dashboard", page_icon="🛡️", layout="wide")

# ---------------- constants ----------------
SEVERITIES = ["critical", "high", "medium", "low"]
# Severity is a status scale: fixed colors, always shown with its label (never color alone).
SEVERITY_COLORS = {"critical": "#d03b3b", "high": "#ec835a", "medium": "#fab219", "low": "#8a8984"}
ENGINES = ["signature", "behavioral", "snort", "correlation"]
ENGINE_COLORS = {"signature": "#2a78d6", "behavioral": "#eb6834", "snort": "#1baf7a",
                 "correlation": "#9b59d0"}
STATUSES = ["new", "investigating", "closed"]
FLAGGED_COLOR, NORMAL_COLOR, TEST_COLOR = "#d03b3b", "#2a78d6", "#fab219"
TARGET_COLOR = "#8a8984"

TIME_RANGES = {  # label -> (seconds back, bucket size for time charts)
    "Last 15 minutes": (15 * 60, "1min"),
    "Last hour": (60 * 60, "5min"),
    "Last 24 hours": (24 * 3600, "1h"),
    "Last 7 days": (7 * 24 * 3600, "6h"),
    "All time": (None, "1D"),
}
ROW_LIMIT = 50_000  # safety cap per table so a busy live sensor can't freeze the page
LOCAL_TZ = datetime.now().astimezone().tzinfo
TZ_NAME = datetime.now().astimezone().tzname()   # e.g. CDT or UTC, shown on every page


# ---------------- address helpers ----------------
def is_subnet(src):
    return isinstance(src, str) and "/" in src


def is_attacker(src):
    """A real external attacker: not our platform, not our own tests, not a campaign subnet."""
    return isinstance(src, str) and src not in PLATFORM_IPS and src not in TEST_IPS and not is_subnet(src)


def in_network(series, cidr):
    """Boolean mask: which addresses in `series` fall inside `cidr`."""
    net = ipaddress.ip_network(cidr, strict=False)

    def check(v):
        try:
            return ipaddress.ip_address(v) in net
        except (TypeError, ValueError):
            return False
    return series.apply(check)


def ip_tag(src):
    """Display label: marks our test traffic and campaign subnets."""
    if src in TEST_IPS:
        return f"{src} (test)"
    if is_subnet(src):
        return f"{src} (campaign)"
    return src


# ---------------- data access ----------------
@st.cache_resource
def get_db():
    """One shared connection + a lock, so Streamlit's threads never use it at the same time."""
    return db.connect(), threading.Lock()


def query(sql, params=()):
    conn, lock = get_db()
    with lock:
        return pd.read_sql_query(sql, conn, params=list(params))


def execute(sql, params=()):
    conn, lock = get_db()
    with lock:
        conn.execute(sql, list(params))
        conn.commit()


def load(table, since, sensors):
    """Rows from one table, filtered by time range and sensor, newest first."""
    where, params = [], []
    if since is not None:
        where.append("ts >= ?")
        params.append(since)
    if sensors:
        where.append(f"sensor IN ({','.join('?' * len(sensors))})")
        params += sensors
    sql = f"SELECT * FROM {table}"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY ts DESC LIMIT ?"
    df = query(sql, params + [ROW_LIMIT])
    df["time"] = (pd.to_datetime(df["ts"], unit="s", utc=True)
                  .dt.tz_convert(LOCAL_TZ).dt.tz_localize(None))
    return df


def infer_engine(row):
    """Alerts written before engine labels existed have no engine value: derive it from the rule name."""
    if isinstance(row["engine"], str) and row["engine"]:
        return row["engine"]
    rule = row["rule"] or ""
    if rule.startswith("Snort:"):
        return "snort"
    if rule.startswith("Signature"):
        return "signature"
    return "behavioral"


def style(fig, height=320):
    fig.update_layout(height=height, margin=dict(l=10, r=10, t=30, b=10), title=None,
                      legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0, title=None),
                      bargap=0.15)
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(gridcolor="rgba(128,128,128,0.15)")
    return fig


def to_local(epoch):
    return pd.Timestamp(epoch, unit="s", tz="UTC").tz_convert(LOCAL_TZ).tz_localize(None)


def range_end(times):
    """Right edge of time charts: now for rolling ranges; the newest event for 'All time'.
    Without this, old datasets (e.g. CICIDS2017 from 2017) get squashed against an axis
    that stretches all the way to today."""
    return to_local(db.now()) if seconds_back else times.max()


def time_axis(fig, start, end):
    """Bars one bucket wide, on an x-axis that spans the whole selected range (not just the busy buckets)."""
    width_ms = pd.Timedelta(bucket).total_seconds() * 1000 * 0.85
    fig.update_traces(width=width_ms, marker_line_width=0)
    fig.update_xaxes(range=[start - pd.Timedelta(bucket), end + pd.Timedelta(bucket)])
    return fig


def outside_labels(fig):
    """Value labels next to the bar, always horizontal and readable."""
    fig.update_traces(textposition="outside", textangle=0, cliponaxis=False)
    return fig


def sev_label(s):
    return {"critical": "🟥 CRITICAL", "high": "🟧 HIGH", "medium": "🟨 MEDIUM", "low": "⬜ LOW"}.get(s, s)


TIME_COL = st.column_config.DatetimeColumn(f"Time ({TZ_NAME})", format="MMM D, HH:mm:ss")


# ---------------- sidebar ----------------
st.sidebar.title("🛡️ IDS Platform")
page = st.sidebar.radio("View", ["Overview", "Alerts", "Investigate", "Topology"])

st.sidebar.divider()
range_label = st.sidebar.selectbox("Time range", list(TIME_RANGES), index=2)
seconds_back, bucket = TIME_RANGES[range_label]

known_sensors = query("SELECT DISTINCT sensor FROM alerts UNION SELECT DISTINCT sensor FROM auth_events "
                      "UNION SELECT DISTINCT sensor FROM net_events")["sensor"].dropna().tolist()
sensors = st.sidebar.multiselect("Sensor", sorted(known_sensors), default=sorted(known_sensors),
                                 help="local = laptop demo, live = Azure VM")
engines = st.sidebar.multiselect("Detection engine", ENGINES, default=ENGINES,
                                 help="signature = known-bad indicators, behavioral = patterns over time, "
                                      "snort = network IDS rules, correlation = escalations built on the "
                                      "others (multi-engine agreement, coordinated campaigns)")
hide_tests = st.sidebar.toggle("Hide my test traffic", value=False,
                               help=f"Hides alerts and events from our own simulations: {', '.join(sorted(TEST_IPS))}")

st.sidebar.divider()
auto = st.sidebar.toggle("Auto-refresh", value=False)
interval = st.sidebar.select_slider("Every", options=[5, 10, 30, 60], value=10,
                                    format_func=lambda s: f"{s}s", disabled=not auto)
if st.sidebar.button("Refresh now", width="stretch"):
    st.rerun()
st.sidebar.caption(f"All times in {TZ_NAME}")


def since_epoch():
    return db.now() - seconds_back if seconds_back else None


# ---------------- pages ----------------
def page_overview(alerts, auth, net):
    st.title("Security Overview")
    st.caption(f"{range_label} · sensors: {', '.join(sensors) or 'none'} · times in {TZ_NAME}")

    open_alerts = alerts[alerts["status"] != "closed"]
    attackers = alerts["src"][alerts["src"].apply(is_attacker)]
    escalations = alerts[alerts["engine"] == "correlation"]

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Alerts", len(alerts))
    c2.metric("Critical + high", int(alerts["severity"].isin(["critical", "high"]).sum()))
    c3.metric("Open (not closed)", len(open_alerts))
    c4.metric("Attacker IPs", attackers.nunique(), help="External sources only: excludes our platform, "
                                                        "our test traffic, and campaign subnets")
    c5.metric("Campaigns", int((escalations["rule"] == "Coordinated Campaign").sum()))
    c6.metric("Login attempts", len(auth))

    if alerts.empty:
        st.info("No alerts in this range. Locally: run `py attack.py all`, then `py engine.py --once`.")
        return

    # Alerts over time, stacked by engine (one axis, counts only)
    st.markdown("**Alerts over time, by detection engine**")
    t = alerts.assign(bucket=alerts["time"].dt.floor(bucket))
    over_time = t.groupby(["bucket", "engine"]).size().reset_index(name="alerts")
    fig = px.bar(over_time, x="bucket", y="alerts", color="engine",
                 color_discrete_map=ENGINE_COLORS, category_orders={"engine": ENGINES},
                 labels={"bucket": "", "alerts": "Alerts", "engine": "Engine"})
    start = to_local(since_epoch()) if seconds_back else t["bucket"].min()
    st.plotly_chart(style(time_axis(fig, start, range_end(t["bucket"]))), width="stretch")

    left, right = st.columns(2)
    with left:
        sev = (alerts["severity"].value_counts().reindex(SEVERITIES).fillna(0)
               .astype(int).reset_index())
        sev.columns = ["severity", "alerts"]
        sev["label"] = sev["severity"].str.upper()
        st.markdown("**Alerts by severity**")
        fig = px.bar(sev, x="alerts", y="label", orientation="h", color="severity",
                     color_discrete_map=SEVERITY_COLORS, text="alerts",
                     labels={"label": "", "alerts": "Alerts"})
        fig.update_layout(showlegend=False)
        outside_labels(fig)
        fig.update_yaxes(categoryorder="array", categoryarray=[s.upper() for s in SEVERITIES][::-1])
        st.plotly_chart(style(fig, 280), width="stretch")
    with right:
        real = alerts[alerts["src"].apply(is_attacker)]
        st.markdown("**Top 10 attacker IPs**")
        if real.empty:
            st.caption("No external attackers in this range.")
        else:
            top = real.groupby("src").agg(alerts=("id", "count"),
                                          worst=("severity", lambda s: min(s, key=SEVERITIES.index)))
            top = top.sort_values("alerts", ascending=False).head(10).reset_index()
            fig = px.bar(top, x="alerts", y="src", orientation="h", text="alerts",
                         labels={"src": "", "alerts": "Alerts", "worst": "Worst severity"},
                         hover_data={"worst": True})
            fig.update_traces(marker_color=NORMAL_COLOR)
            outside_labels(fig)
            fig.update_yaxes(categoryorder="total ascending")
            st.plotly_chart(style(fig, 280), width="stretch")

    st.subheader("Escalations")
    if escalations.empty:
        st.caption("No correlated attacks or coordinated campaigns in this range.")
    else:
        e = escalations[["id", "time", "severity", "rule", "src", "status", "description"]].copy()
        e["severity"] = e["severity"].map(sev_label)
        st.dataframe(e, hide_index=True, width="stretch", column_config={
            "id": st.column_config.NumberColumn("ID", width="small"), "time": TIME_COL,
            "severity": "Severity", "rule": "Escalation", "src": "Source / subnet",
            "status": "Status", "description": "Evidence"})

    st.subheader("Honeypot intelligence")
    a, b, c = st.columns(3)
    if auth.empty:
        a.info("No login attempts in this range.")
    else:
        a.caption("Most-tried usernames")
        a.dataframe(auth["username"].value_counts().head(10).rename_axis("username")
                    .reset_index(name="attempts"), hide_index=True, width="stretch",
                    column_config={"username": "Username", "attempts": "Attempts"})
        b.caption("Most-tried passwords")
        b.dataframe(auth["password"].value_counts().head(10).rename_axis("password")
                    .reset_index(name="attempts"), hide_index=True, width="stretch",
                    column_config={"password": "Password", "attempts": "Attempts"})
    if net.empty:
        c.info("No network events in this range.")
    else:
        c.caption("Most-targeted ports")
        c.dataframe(net["dport"].value_counts().head(10).rename_axis("port")
                    .reset_index(name="hits"), hide_index=True, width="stretch",
                    column_config={"port": st.column_config.NumberColumn("Port", format="%d"), "hits": "Hits"})


def status_controls(alerts, key):
    """Pick alerts by ID and set their status."""
    if alerts.empty:
        return
    with st.expander("Update alert status"):
        labels = {f"#{r.id} · {r.severity.upper()} · {r.rule} · {r.src}": int(r.id)
                  for r in alerts.itertuples()}
        picked = st.multiselect("Alerts", list(labels), key=f"{key}_pick")
        new_status = st.radio("Set status to", STATUSES, horizontal=True, key=f"{key}_status")
        if st.button("Apply", key=f"{key}_apply", disabled=not picked):
            ids = [labels[p] for p in picked]
            execute(f"UPDATE alerts SET status = ? WHERE id IN ({','.join('?' * len(ids))})",
                    [new_status] + ids)
            st.session_state["flash"] = f"{len(ids)} alert(s) set to {new_status}."
            st.rerun()


def show_flash():
    """Show the confirmation from the last status update (it has to survive the rerun)."""
    msg = st.session_state.pop("flash", None)
    if msg:
        st.success(msg)


def page_alerts(alerts):
    st.title("Alert Queue")
    show_flash()
    f1, f2 = st.columns(2)
    sev_pick = f1.multiselect("Severity", SEVERITIES, default=SEVERITIES)
    status_pick = f2.multiselect("Status", STATUSES, default=["new", "investigating"])
    view = alerts[alerts["severity"].isin(sev_pick) & alerts["status"].isin(status_pick)]

    if view.empty:
        st.info("No alerts match these filters.")
        return

    st.caption(f"{len(view)} alert{'s' if len(view) != 1 else ''} · click a row for details")
    table = view[["id", "time", "severity", "rule", "src", "engine", "sensor", "status", "description"]].copy()
    table["severity"] = table["severity"].map(sev_label)
    table["src"] = table["src"].map(ip_tag)
    event = st.dataframe(
        table, hide_index=True, width="stretch", height=420,
        on_select="rerun", selection_mode="single-row", key="alert_table",
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small"),
            "time": TIME_COL,
            "severity": "Severity", "rule": "Rule", "src": "Source", "engine": "Engine",
            "sensor": "Sensor", "status": "Status", "description": "Description",
        },
    )

    rows = event.selection.rows if event and event.selection else []
    if rows:
        a = view.iloc[rows[0]]
        st.subheader(f"Alert #{a['id']}: {a['rule']}")
        d1, d2, d3, d4 = st.columns(4)
        d1.metric("Severity", a["severity"].upper())
        d2.metric("Source", ip_tag(a["src"]))
        port = "" if pd.isna(a["dport"]) or int(a["dport"]) == 0 else f":{int(a['dport'])}"
        d3.metric("Destination", f"{a['dst'] or '-'}{port}")
        d4.metric("Engine / sensor", f"{a['engine']} / {a['sensor']}")
        st.write(a["description"])
        if is_subnet(a["src"]):
            st.caption("Campaign alert: open **Investigate** and pick this subnet to see every member IP.")
        if isinstance(a["raw"], str) and a["raw"]:
            st.caption("Raw Snort event")
            try:
                st.json(json.loads(a["raw"]))
            except json.JSONDecodeError:
                st.code(a["raw"])

    status_controls(view, "queue")


def page_investigate(alerts, auth, net):
    st.title("Investigate an IP or campaign")
    show_flash()
    activity = (pd.concat([alerts["src"], auth["src"], net["src"]]).dropna()
                .loc[lambda s: ~s.isin(PLATFORM_IPS)].value_counts())
    if activity.empty:
        st.info("No activity in this range.")
        return

    # Campaign subnets first (they are the most important leads), then single IPs by activity.
    subnets = [s for s in activity.index if is_subnet(s)]
    singles = [s for s in activity.index if not is_subnet(s)]

    def events_for(src):
        """A campaign's count is the activity of every member IP, not just the campaign alert."""
        if not is_subnet(src):
            return int(activity[src])
        return int(activity[[s for s in singles if in_network(pd.Series([s]), src).iloc[0]]].sum()
                   + activity[src])

    target = st.selectbox("Source (campaigns first, then most active IPs)", subnets + singles,
                          format_func=lambda x: f"{ip_tag(x)}  ({events_for(x)} events)")

    if is_subnet(target):
        # A campaign: everything from any IP inside the subnet, plus the campaign alert itself.
        ip_alerts = alerts[(alerts["src"] == target) | in_network(alerts["src"], target)]
        ip_auth = auth[in_network(auth["src"], target)]
        ip_net = net[in_network(net["src"], target)]
        members = pd.concat([ip_alerts["src"], ip_auth["src"], ip_net["src"]])
        members = members[members != target].value_counts()
        st.caption(f"Coordinated campaign: {len(members)} member IPs from {target} in this range")
    else:
        ip_alerts, ip_auth, ip_net = alerts[alerts["src"] == target], auth[auth["src"] == target], net[net["src"] == target]
        members = None
        if target in TEST_IPS:
            st.caption("This is our own test traffic (attack simulations), not a real attacker.")

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alerts", len(ip_alerts))
    c2.metric("Login attempts", len(ip_auth))
    c3.metric("Network events", len(ip_net))
    seen = pd.concat([ip_alerts["time"], ip_auth["time"], ip_net["time"]])
    c4.metric(f"First seen ({TZ_NAME})", f"{seen.min():%b %d %H:%M}" if not seen.empty else "-")

    if members is not None and not members.empty:
        st.subheader("Member IPs")
        st.dataframe(members.rename_axis("ip").reset_index(name="events"), hide_index=True,
                     width="stretch", column_config={"ip": "IP", "events": "Events"})

    # Activity timeline: one axis (event count), one series per event type
    tl = pd.concat([
        ip_auth[["time"]].assign(kind="login attempt"),
        ip_net[["time"]].assign(kind="network event"),
        ip_alerts[["time"]].assign(kind="alert"),
    ])
    if not tl.empty:
        tl = tl.assign(bucket=tl["time"].dt.floor(bucket)).groupby(["bucket", "kind"]).size().reset_index(name="events")
        st.markdown(f"**Activity from {target}**")
        fig = px.bar(tl, x="bucket", y="events", color="kind",
                     color_discrete_map={"login attempt": "#2a78d6", "network event": "#1baf7a",
                                         "alert": "#eb6834"},
                     category_orders={"kind": ["login attempt", "network event", "alert"]},
                     labels={"bucket": "", "events": "Events", "kind": ""})
        start = to_local(since_epoch()) if seconds_back else tl["bucket"].min()
        st.plotly_chart(style(time_axis(fig, start, range_end(tl["bucket"])), 260), width="stretch")

    st.subheader("Alerts")
    if ip_alerts.empty:
        st.caption("No alerts for this source.")
    else:
        t = ip_alerts[["id", "time", "severity", "rule", "src", "engine", "status", "description"]].copy()
        t["severity"] = t["severity"].map(sev_label)
        st.dataframe(t, hide_index=True, width="stretch", column_config={
            "id": st.column_config.NumberColumn("ID", width="small"), "time": TIME_COL,
            "severity": "Severity", "rule": "Rule", "src": "Source", "engine": "Engine",
            "status": "Status", "description": "Description"})
        status_controls(ip_alerts, "investigate")

    left, right = st.columns(2)
    with left:
        st.subheader("Credentials tried")
        if ip_auth.empty:
            st.caption("None.")
        else:
            creds = ip_auth.groupby(["username", "password"]).size().reset_index(name="attempts")
            st.dataframe(creds.sort_values("attempts", ascending=False), hide_index=True, width="stretch",
                         column_config={"username": "Username", "password": "Password", "attempts": "Attempts"})
    with right:
        st.subheader("Ports targeted")
        if ip_net.empty:
            st.caption("None.")
        else:
            ports = ip_net.groupby(["dst", "dport"]).size().reset_index(name="hits")
            st.dataframe(ports.sort_values("hits", ascending=False), hide_index=True, width="stretch",
                         column_config={"dst": "Destination",
                                        "dport": st.column_config.NumberColumn("Port", format="%d"),
                                        "hits": "Hits"})


def component_layout(g):
    """Lay out each separate cluster on its own, then place clusters side by side in a grid.

    A single spring layout pushes unconnected clusters into the corners and squashes each one;
    laying them out separately keeps every cluster readable.
    """
    comps = sorted(nx.weakly_connected_components(g), key=len, reverse=True)
    cols = math.ceil(math.sqrt(len(comps)))
    pos = {}
    for i, comp in enumerate(comps):
        sub = g.subgraph(comp).to_undirected()
        if len(comp) == 1:
            p = {next(iter(comp)): (0.0, 0.0)}
        else:
            p = nx.spring_layout(sub, seed=42, k=2 / math.sqrt(len(comp)), iterations=200)
        xs, ys = [v[0] for v in p.values()], [v[1] for v in p.values()]
        span = max(max(xs) - min(xs), max(ys) - min(ys)) or 1
        cx, cy = (max(xs) + min(xs)) / 2, (max(ys) + min(ys)) / 2
        ox, oy = (i % cols) * 2.6, -(i // cols) * 2.6
        for n, (x, y) in p.items():
            pos[n] = (ox + (x - cx) / span * 2, oy + (y - cy) / span * 2)
    return pos


def page_topology(alerts, net):
    st.title("Network Topology")
    # Our own platform traffic (VM -> Azure WireServer, metadata service) is not part of the threat picture.
    # The VM (172.16.0.4) stays as a target node; only its own outbound traffic is dropped.
    infra = PLATFORM_IPS - {"172.16.0.4"}
    net = net[~net["src"].isin(PLATFORM_IPS) & ~net["dst"].isin(infra)]
    if net.empty:
        st.info("No network traffic in this range. Locally: `py attack.py all`.")
        return
    top_n = st.slider("Show the most active sources", 5, 100, 25,
                      help="A public sensor sees thousands of IPs; the graph stays readable by capping it.")
    busiest = net["src"].value_counts().head(top_n).index
    edges = net[net["src"].isin(busiest)].groupby(["src", "dst"]).size().reset_index(name="weight")
    flagged = set(alerts["src"].dropna())
    sources = set(edges["src"])

    g = nx.from_pandas_edgelist(edges, "src", "dst", edge_attr="weight", create_using=nx.DiGraph())
    pos = component_layout(g)

    ex, ey = [], []
    for a, b in g.edges():
        ex += [pos[a][0], pos[b][0], None]
        ey += [pos[a][1], pos[b][1], None]
    traces = [go.Scatter(x=ex, y=ey, mode="lines", line=dict(width=1, color="rgba(128,128,128,0.45)"),
                         hoverinfo="none", showlegend=False)]

    def role(n):
        if n in PLATFORM_IPS:
            return "Target (receives traffic)"   # our own sensor is never drawn as an attacker
        if n in TEST_IPS:
            return "Our test traffic"
        if n in flagged:
            return "Attacker (has alerts)"
        return "Source (no alerts)" if n in sources else "Target (receives traffic)"

    label_all = g.number_of_nodes() <= 12
    groups = [("Attacker (has alerts)", FLAGGED_COLOR, "circle"),
              ("Our test traffic", TEST_COLOR, "square"),
              ("Source (no alerts)", NORMAL_COLOR, "circle"),
              ("Target (receives traffic)", TARGET_COLOR, "diamond")]
    for name, color, symbol in groups:
        nodes = [n for n in g.nodes() if role(n) == name]
        if not nodes:
            continue
        # Label attackers and targets; plain sources show their IP on hover only (keeps clusters legible).
        labels = [n if (label_all or name != "Source (no alerts)") else "" for n in nodes]
        traces.append(go.Scatter(
            x=[pos[n][0] for n in nodes], y=[pos[n][1] for n in nodes],
            mode="markers+text", text=labels, textposition="top center", name=name,
            textfont=dict(size=11),
            hovertext=[f"<b>{n}</b><br>{name}<br>sends to {g.out_degree(n)} · receives from {g.in_degree(n)}"
                       for n in nodes],
            hoverinfo="text",
            marker=dict(symbol=symbol, color=color, line=dict(width=2, color="rgba(255,255,255,0.8)"),
                        size=[12 + min(2 * g.degree(n), 24) for n in nodes]),
        ))

    fig = go.Figure(traces)
    fig.update_layout(height=600, margin=dict(l=0, r=0, t=30, b=0),
                      legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0),
                      xaxis=dict(visible=False), yaxis=dict(visible=False, scaleanchor="x"))
    st.plotly_chart(fig, width="stretch")
    st.caption(f"{g.number_of_nodes()} hosts, {g.number_of_edges()} connections · "
               "hover a node for its IP and traffic · node size = number of connections · "
               "platform traffic (VM, Azure infrastructure) hidden")


# ---------------- render ----------------
@st.fragment(run_every=interval if auto else None)
def render():
    since = since_epoch()
    alerts = load("alerts", since, sensors)
    alerts["engine"] = alerts.apply(infer_engine, axis=1) if not alerts.empty else alerts["engine"]
    alerts["status"] = alerts["status"].fillna("new")
    alerts = alerts[alerts["engine"].isin(engines)]
    auth = load("auth_events", since, sensors)
    net = load("net_events", since, sensors)

    if hide_tests:
        alerts = alerts[~alerts["src"].isin(TEST_IPS)]
        auth = auth[~auth["src"].isin(TEST_IPS)]
        net = net[~net["src"].isin(TEST_IPS)]

    if page == "Overview":
        page_overview(alerts, auth, net)
    elif page == "Alerts":
        page_alerts(alerts)
    elif page == "Investigate":
        page_investigate(alerts, auth, net)
    else:
        page_topology(alerts, net)

    st.caption(f"Updated {datetime.now():%H:%M:%S} {TZ_NAME}"
               + (f" · auto-refresh every {interval}s" if auto else ""))


render()
