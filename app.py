from __future__ import annotations

import csv
import hashlib
import hmac
import io
import os
import secrets
from collections import defaultdict
from typing import Any

import psycopg2
from psycopg2.extras import RealDictCursor
import plotly.graph_objects as go
import streamlit as st

# -----------------------------------------------------------------------------
# KONFIGURASI APLIKASI
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="Diabetes Data Insight | Dashboard Analitik",
    page_icon="🩺",
    layout="wide",
    initial_sidebar_state="expanded",
)

AGES_ORDER = [
    "[0-10)", "[10-20)", "[20-30)", "[30-40)", "[40-50)",
    "[50-60)", "[60-70)", "[70-80)", "[80-90)", "[90-100)",
]
READMIT_ORDER = ["<30", ">30", "NO"]
A1C_ORDER = ["Not Measured", "Norm", ">7", ">8"]
COLORS = {"<30": "#F472B6", ">30": "#38BDF8", "NO": "#A78BFA"}
A1C_COLORS = {
    "Not Measured": "#94A3B8", "Norm": "#34D399", ">7": "#FBBF24", ">8": "#FB7185"
}

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&display=swap');
    html, body, [class*="css"] { font-family: 'DM Sans', sans-serif; }
    .stApp { background: #0B1020; color: #E5E7EB; }
    [data-testid="stSidebar"] { background: #11182B; border-right: 1px solid #26324A; }
    .block-container { padding-top: 1.6rem; padding-bottom: 2.5rem; max-width: 1500px; }
    .hero { padding: 1.35rem 1.5rem; border: 1px solid #2A3650; border-radius: 18px;
            background: linear-gradient(115deg, rgba(244,114,182,.15), rgba(56,189,248,.08));
            margin-bottom: 1rem; }
    .eyebrow { color: #F9A8D4; font-size: .75rem; font-weight: 800; letter-spacing: .13em; text-transform: uppercase; }
    .hero h1 { margin: .25rem 0 .35rem 0; font-size: clamp(1.55rem, 3vw, 2.25rem); color: #F8FAFC; }
    .hero p { color: #AAB6CC; margin: 0; font-size: .93rem; }
    .section-title { color: #F8FAFC; font-size: 1.12rem; font-weight: 800; margin: .6rem 0 .15rem 0; }
    .section-subtitle { color: #94A3B8; font-size: .82rem; margin-bottom: .75rem; }
    .insight { background: #121C31; border: 1px solid #2A3650; border-left: 4px solid #F472B6;
               border-radius: 12px; padding: .9rem 1rem; min-height: 94px; }
    .insight-label { color: #AAB6CC; font-size: .76rem; margin-bottom: .3rem; }
    .insight-value { color: #F8FAFC; font-size: 1.05rem; font-weight: 800; }
    .small-note { color: #94A3B8; font-size: .78rem; }
    div[data-testid="stMetric"] { background: #121C31; border: 1px solid #2A3650;
       padding: 14px 16px; border-radius: 14px; }
    div[data-testid="stMetricLabel"] { color: #AAB6CC; }
    div[data-testid="stMetricValue"] { color: #F8FAFC; }
    .stButton button, .stDownloadButton button, .stFormSubmitButton button {
       border-radius: 10px; font-weight: 700; }
    hr { border-color: #26324A; }
    </style>
    """,
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# DATABASE DAN AUTENTIKASI
# -----------------------------------------------------------------------------
def get_database_url() -> str:
    value = os.environ.get("DATABASE_URL", "")
    if not value:
        try:
            value = st.secrets["DATABASE_URL"]
        except Exception:
            value = ""
    if not value:
        raise RuntimeError("DATABASE_URL belum diatur pada Streamlit Secrets.")
    return value


def get_connection():
    return psycopg2.connect(get_database_url(), connect_timeout=12)


def hash_password(password: str, salt_hex: str) -> str:
    salt = bytes.fromhex(salt_hex)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000).hex()


def register_user(username: str, password: str) -> tuple[bool, str]:
    clean_username = username.strip()
    if len(clean_username) < 3:
        return False, "Username minimal 3 karakter."
    if len(clean_username) > 40 or not clean_username.replace("_", "").replace("-", "").isalnum():
        return False, "Username hanya boleh berisi huruf, angka, garis bawah, atau tanda hubung."
    if len(password) < 8:
        return False, "Password minimal 8 karakter."

    salt_hex = secrets.token_hex(16)
    password_hash = hash_password(password, salt_hex)
    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO dashboard_users (username, username_key, salt, password_hash) "
                    "VALUES (%s, %s, %s, %s) ON CONFLICT (username_key) DO NOTHING RETURNING username;",
                    (clean_username, clean_username.lower(), salt_hex, password_hash),
                )
                inserted = cur.fetchone()
        if inserted:
            return True, clean_username
        return False, "Username sudah digunakan. Silakan pilih username lain."
    except Exception as exc:
        message = str(exc).lower()
        if "dashboard_users" in message or "relation" in message:
            return False, "Tabel akun belum dibuat. Jalankan SQL pada file PANDUAN_DEPLOYMENT.txt di Supabase."
        return False, "Registrasi gagal. Periksa koneksi database dan izin tabel akun."


def authenticate_user(username: str, password: str) -> tuple[bool, str]:
    try:
        with get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT username, salt, password_hash FROM dashboard_users WHERE username_key = %s LIMIT 1;",
                    (username.strip().lower(),),
                )
                record = cur.fetchone()
        if not record:
            return False, "Username atau password tidak sesuai."
        candidate = hash_password(password, record["salt"])
        if hmac.compare_digest(candidate, record["password_hash"]):
            return True, record["username"]
        return False, "Username atau password tidak sesuai."
    except Exception:
        return False, "Login gagal. Periksa koneksi database atau tabel akun."


@st.cache_data(ttl=300, show_spinner="Mengambil data analitik dari Supabase...")
def fetch_dashboard_data():
    queries = {
        "age": "SELECT * FROM agg_age_readmitted;",
        "pattern": "SELECT * FROM agg_age_pattern_summary;",
        "a1c": 'SELECT * FROM agg_a1c_readmitted;'
    }
    data: dict[str, list[dict[str, Any]]] = {}
    with get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            for key, query in queries.items():
                cur.execute(query)
                data[key] = [dict(row) for row in cur.fetchall()]
    return data


def as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def as_float(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def fmt_num(value: int | float) -> str:
    return f"{value:,.0f}".replace(",", ".")


def fmt_pct(value: float) -> str:
    return f"{value:.2f}%".replace(".", ",")


def make_csv(rows: list[dict[str, Any]]) -> bytes:
    if not rows:
        return "Tidak ada data untuk filter ini.\n".encode("utf-8-sig")
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8-sig")


def plot_layout(fig: go.Figure, *, height: int = 390, barmode: str | None = None) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(18,28,49,.45)",
        font=dict(family="DM Sans, sans-serif", color="#CBD5E1", size=12),
        title_font=dict(size=15, color="#F8FAFC"),
        height=height,
        margin=dict(l=18, r=18, t=58, b=35),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="left", x=0),
        hoverlabel=dict(bgcolor="#111827", font_color="#F8FAFC"),
        barmode=barmode or "group",
    )
    fig.update_xaxes(showgrid=False, linecolor="#334155")
    fig.update_yaxes(gridcolor="rgba(148,163,184,.13)", zeroline=False)
    return fig

# -----------------------------------------------------------------------------
# STATE DAN SIDEBAR
# -----------------------------------------------------------------------------
if "user" not in st.session_state:
    st.session_state.user = None

with st.sidebar:
    st.markdown("## 🩺 Diabetes Data Insight")
    st.caption("Dashboard analitik historis")
    st.divider()
    if st.session_state.user:
        st.success(f"Login sebagai {st.session_state.user}")
        if st.button("Keluar", use_container_width=True):
            st.session_state.user = None
            st.rerun()
    else:
        login_tab, signup_tab = st.tabs(["Masuk", "Daftar"])
        with login_tab:
            with st.form("login_form"):
                login_name = st.text_input("Username", key="login_name")
                login_password = st.text_input("Password", type="password", key="login_password")
                login_submit = st.form_submit_button("Masuk", use_container_width=True)
            if login_submit:
                ok, result = authenticate_user(login_name, login_password)
                if ok:
                    st.session_state.user = result
                    st.rerun()
                st.error(result)
        with signup_tab:
            with st.form("signup_form"):
                new_name = st.text_input("Username baru", key="new_name")
                new_password = st.text_input("Password, minimal 8 karakter", type="password", key="new_password")
                confirm_password = st.text_input("Ulangi password", type="password", key="confirm_password")
                signup_submit = st.form_submit_button("Buat akun", use_container_width=True)
            if signup_submit:
                if new_password != confirm_password:
                    st.error("Konfirmasi password tidak sama.")
                else:
                    ok, result = register_user(new_name, new_password)
                    if ok:
                        st.session_state.user = result
                        st.rerun()
                    st.error(result)

    st.divider()
    st.markdown("### Filter analisis")
    st.caption("Filter usia dan readmission memengaruhi KPI serta grafik utama.")

# -----------------------------------------------------------------------------
# LOAD DATA
# -----------------------------------------------------------------------------
st.markdown(
    """
    <div class="hero">
      <div class="eyebrow">Medical Big Data Analytics</div>
      <h1>Pola Pelayanan Pasien Diabetes</h1>
      <p>Eksplorasi distribusi encounter, readmission, lama rawat inap, dan hasil HbA1c
      berdasarkan dataset Diabetes 130-US Hospitals (1999–2008).</p>
    </div>
    """,
    unsafe_allow_html=True,
)

try:
    raw = fetch_dashboard_data()
except Exception as exc:
    st.error("Dashboard belum dapat mengambil data dari Supabase.")
    st.code(str(exc))
    st.info("Periksa nilai DATABASE_URL pada Streamlit Secrets dan pastikan tiga tabel agregasi tersedia.")
    st.stop()

age_rows = raw["age"]
pattern_rows = raw["pattern"]
a1c_rows = raw["a1c"]
if not age_rows or not pattern_rows or not a1c_rows:
    st.warning("Satu atau lebih tabel agregasi tidak memiliki data. Periksa proses preprocessing dan pengisian Supabase.")
    st.stop()

available_ages = [a for a in AGES_ORDER if a in {str(r.get("age", "")) for r in age_rows}]
available_ages += sorted({str(r.get("age")) for r in age_rows} - set(available_ages))
available_readmits = [s for s in READMIT_ORDER if s in {str(r.get("readmitted", "")) for r in age_rows}]
available_a1c = [c for c in A1C_ORDER if c in {str(r.get("A1Cresult_clean", "")) for r in a1c_rows}]
available_a1c += sorted({str(r.get("A1Cresult_clean")) for r in a1c_rows} - set(available_a1c))

with st.sidebar:
    selected_ages = st.multiselect("Rentang usia", available_ages, default=available_ages, key="age_filter")
    selected_readmits = st.multiselect("Status readmission", available_readmits, default=available_readmits, key="readmit_filter")
    selected_a1c = st.multiselect("Kategori HbA1c", available_a1c, default=available_a1c, key="a1c_filter")
    if st.button("Atur ulang filter", use_container_width=True):
        st.session_state["age_filter_reset"] = True
        st.rerun()

# Streamlit widget defaults are reset by deleting widget state before rerun.
if st.session_state.pop("age_filter_reset", False):
    for key in ("age_filter", "readmit_filter", "a1c_filter"):
        st.session_state.pop(key, None)
    st.rerun()

# -----------------------------------------------------------------------------
# FILTER DATA DAN PERHITUNGAN YANG KONSISTEN
# -----------------------------------------------------------------------------
filtered_age = [
    r for r in age_rows
    if str(r.get("age")) in selected_ages and str(r.get("readmitted")) in selected_readmits
]
filtered_pattern = [r for r in pattern_rows if str(r.get("age")) in selected_ages]
filtered_a1c = [
    r for r in a1c_rows
    if str(r.get("readmitted")) in selected_readmits
    and str(r.get("A1Cresult_clean")) in selected_a1c
]

counts_by_age: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
for row in filtered_age:
    counts_by_age[str(row["age"])][str(row["readmitted"])] += as_int(row.get("encounter_count"))

age_summary = []
for row in filtered_pattern:
    age = str(row["age"])
    status_counts = counts_by_age[age]
    filtered_total = sum(status_counts.values())
    early_count = status_counts.get("<30", 0)
    age_summary.append({
        "Rentang usia": age,
        "Total encounter terpilih": filtered_total,
        "Readmission <30 hari": early_count,
        "Proporsi <30 dari status terpilih (%)": round(early_count / filtered_total * 100, 2) if filtered_total else 0,
        "Rata-rata lama rawat semua status (hari)": round(as_float(row.get("mean_stay_days")), 2),
        "Rata-rata jumlah obat": round(as_float(row.get("mean_medications")), 2),
    })

# Total encounter dan readmission dihitung dari baris yang benar-benar lolos kedua filter.
total_encounters = sum(sum(v.values()) for v in counts_by_age.values())
early_readmit = sum(v.get("<30", 0) for v in counts_by_age.values())
early_rate = (early_readmit / total_encounters * 100) if total_encounters else 0.0

# Mean stay pada tabel agregasi hanya tersedia per kelompok usia, bukan per kombinasi usia-status.
# Karena itu, KPI ini memakai rata-rata berbobot jumlah encounter dan diberi keterangan cakupan.
weighted_numerator = sum(
    as_float(row.get("mean_stay_days")) * as_int(row.get("total_encounters"))
    for row in filtered_pattern
)
weighted_denominator = sum(as_int(row.get("total_encounters")) for row in filtered_pattern)
weighted_stay = weighted_numerator / weighted_denominator if weighted_denominator else 0.0

# -----------------------------------------------------------------------------
# KPI
# -----------------------------------------------------------------------------
st.markdown('<div class="section-title">Ringkasan indikator</div>', unsafe_allow_html=True)
st.markdown('<div class="section-subtitle">Nilai berikut mengikuti filter usia dan status readmission, kecuali keterangan yang dinyatakan khusus.</div>', unsafe_allow_html=True)
k1, k2, k3, k4 = st.columns(4)
k1.metric("Total encounter", fmt_num(total_encounters))
k2.metric("Readmission <30 hari", fmt_num(early_readmit))
k3.metric("Proporsi readmission <30", fmt_pct(early_rate))
k4.metric("Rata-rata lama rawat", f"{weighted_stay:.2f} hari".replace(".", ","))
st.caption("Rata-rata lama rawat dihitung berbobot berdasarkan total encounter per kelompok usia. Nilai ini mengikuti filter usia, tetapi tidak mengikuti filter status readmission karena tabel agregasi lama rawat tidak memiliki rincian usia dan status secara bersamaan.")

# -----------------------------------------------------------------------------
# VISUALISASI DISTRIBUSI USIA
# -----------------------------------------------------------------------------
st.markdown('<div class="section-title">1. Distribusi encounter dan readmission</div>', unsafe_allow_html=True)
st.markdown('<div class="section-subtitle">Bandingkan jumlah encounter dan komposisi status readmission pada setiap kelompok usia.</div>', unsafe_allow_html=True)
chart_left, chart_right = st.columns(2)
with chart_left:
    fig_count = go.Figure()
    for status in selected_readmits:
        y = [counts_by_age[age].get(status, 0) for age in selected_ages]
        fig_count.add_bar(name=status, x=selected_ages, y=y, marker_color=COLORS.get(status, "#CBD5E1"),
                          hovertemplate="Usia: %{x}<br>Encounter: %{y:,}<extra>%{fullData.name}</extra>")
    fig_count.update_layout(title="Jumlah encounter per kelompok usia", xaxis_title="Rentang usia", yaxis_title="Jumlah encounter")
    plot_layout(fig_count)
    st.plotly_chart(fig_count, use_container_width=True)
with chart_right:
    fig_share = go.Figure()
    for status in selected_readmits:
        shares = []
        for age in selected_ages:
            denom = sum(counts_by_age[age].values())
            shares.append(counts_by_age[age].get(status, 0) / denom * 100 if denom else 0)
        fig_share.add_bar(name=status, x=selected_ages, y=shares, marker_color=COLORS.get(status, "#CBD5E1"),
                          hovertemplate="Usia: %{x}<br>Proporsi: %{y:.2f}%<extra>%{fullData.name}</extra>")
    fig_share.update_layout(title="Proporsi status readmission dalam filter", xaxis_title="Rentang usia", yaxis_title="Proporsi (%)", barnorm="percent")
    plot_layout(fig_share, barmode="stack")
    st.plotly_chart(fig_share, use_container_width=True)

# -----------------------------------------------------------------------------
# RINGKASAN DAN TEMUAN OTOMATIS
# -----------------------------------------------------------------------------
st.markdown('<div class="section-title">2. Ringkasan pola berdasarkan usia</div>', unsafe_allow_html=True)
if age_summary:
    summary_cols = st.columns(3)
    nonzero = [r for r in age_summary if r["Total encounter terpilih"] > 0]
    if nonzero:
        highest_volume = max(nonzero, key=lambda x: x["Total encounter terpilih"])
        highest_rate = max(nonzero, key=lambda x: x["Proporsi <30 dari status terpilih (%)"])
        summary_cols[0].markdown(f'<div class="insight"><div class="insight-label">Encounter terbanyak</div><div class="insight-value">{highest_volume["Rentang usia"]}</div><div class="small-note">{fmt_num(highest_volume["Total encounter terpilih"])} encounter</div></div>', unsafe_allow_html=True)
        summary_cols[1].markdown(f'<div class="insight"><div class="insight-label">Proporsi readmission <30 tertinggi</div><div class="insight-value">{highest_rate["Rentang usia"]}</div><div class="small-note">{fmt_pct(highest_rate["Proporsi <30 dari status terpilih (%)"])}</div></div>', unsafe_allow_html=True)
    else:
        st.info("Tidak ada encounter yang sesuai dengan filter saat ini.")
    measured_total = sum(as_int(r.get("encounter_count")) for r in filtered_a1c)
    not_measured = sum(as_int(r.get("encounter_count")) for r in filtered_a1c if str(r.get("A1Cresult_clean")) == "Not Measured")
    nm_rate = not_measured / measured_total * 100 if measured_total else 0
    summary_cols[2].markdown(f'<div class="insight"><div class="insight-label">HbA1c tidak tercatat</div><div class="insight-value">{fmt_pct(nm_rate)}</div><div class="small-note">Dari data HbA1c pada status terpilih, tidak mengikuti filter usia.</div></div>', unsafe_allow_html=True)

    st.caption("Kolom rata-rata lama rawat berasal dari agregasi semua status readmission pada kelompok usia tersebut. Kolom ini tidak berubah ketika filter status readmission dipersempit.")
    st.dataframe(age_summary, use_container_width=True, hide_index=True,
                 column_config={
                     "Total encounter terpilih": st.column_config.NumberColumn(format="%d"),
                     "Readmission <30 hari": st.column_config.NumberColumn(format="%d"),
                     "Proporsi <30 dari status terpilih (%)": st.column_config.NumberColumn(format="%.2f%%"),
                     "Rata-rata lama rawat semua status (hari)": st.column_config.NumberColumn(format="%.2f"),
                     "Rata-rata jumlah obat": st.column_config.NumberColumn(format="%.2f"),
                 })
else:
    st.info("Pilih minimal satu rentang usia dan satu status readmission untuk melihat ringkasan.")

# -----------------------------------------------------------------------------
# ANALISIS HbA1c
# -----------------------------------------------------------------------------
st.markdown('<div class="section-title">3. Distribusi hasil pemeriksaan HbA1c</div>', unsafe_allow_html=True)
st.markdown('<div class="section-subtitle">Grafik mengikuti filter status readmission dan kategori HbA1c. Tabel HbA1c yang tersedia tidak memiliki dimensi usia.</div>', unsafe_allow_html=True)
a1c_counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
for row in filtered_a1c:
    a1c_counts[str(row["A1Cresult_clean"])][str(row["readmitted"])] += as_int(row.get("encounter_count"))
fig_a1c = go.Figure()
for status in selected_readmits:
    fig_a1c.add_bar(
        name=status,
        x=selected_a1c,
        y=[a1c_counts[category].get(status, 0) for category in selected_a1c],
        marker_color=COLORS.get(status, "#CBD5E1"),
        hovertemplate="HbA1c: %{x}<br>Encounter: %{y:,}<extra>%{fullData.name}</extra>",
    )
fig_a1c.update_layout(title="Jumlah encounter berdasarkan kategori HbA1c", xaxis_title="Kategori HbA1c", yaxis_title="Jumlah encounter")
plot_layout(fig_a1c)
st.plotly_chart(fig_a1c, use_container_width=True)

# Table HbA1c with counts and shares across selected categories/statuses.
a1c_table = []
for category in selected_a1c:
    row_counts = a1c_counts[category]
    total = sum(row_counts.values())
    a1c_table.append({
        "Kategori HbA1c": category,
        "Encounter <30": row_counts.get("<30", 0),
        "Encounter >30": row_counts.get(">30", 0),
        "Encounter NO": row_counts.get("NO", 0),
        "Total encounter": total,
    })
if a1c_table:
    st.dataframe(a1c_table, use_container_width=True, hide_index=True)

# -----------------------------------------------------------------------------
# METODOLOGI, KETERBATASAN, EKSPOR
# -----------------------------------------------------------------------------
with st.expander("Cara membaca hasil analisis dan batasan data"):
    st.markdown(
        """
        - Unit analisis adalah encounter atau episode pelayanan, bukan pasien unik.
        - Dataset bersifat historis, berasal dari 130 rumah sakit di Amerika Serikat pada periode 1999–2008.
        - Readmission `<30` berarti rawat kembali kurang dari 30 hari, `>30` lebih dari 30 hari, dan `NO` tidak tercatat rawat kembali.
        - `Not Measured` berarti hasil HbA1c tidak tercatat. Kategori ini tidak boleh dianggap sebagai HbA1c normal.
        - Analisis bersifat deskriptif. Grafik tidak membuktikan hubungan sebab-akibat dan tidak digunakan untuk diagnosis atau rekomendasi terapi.
        - Grafik HbA1c mengikuti filter status dan HbA1c, tetapi tidak mengikuti filter usia karena tabel agregasi HbA1c tidak menyimpan dimensi usia.
        """
    )

st.divider()
left_footer, right_footer = st.columns([2, 1])
with left_footer:
    st.caption("Sumber: Diabetes 130-US Hospitals for Years 1999–2008, UCI Machine Learning Repository. Dashboard dikembangkan untuk proyek Analitik Big Data.")
    st.caption("Data yang ditampilkan berupa agregasi. Dashboard tidak menyediakan pencarian atau identifikasi pasien individual.")
with right_footer:
    if st.session_state.user:
        st.download_button(
            "Unduh ringkasan usia (CSV)",
            data=make_csv(age_summary),
            file_name="ringkasan_analitik_diabetes.csv",
            mime="text/csv",
            use_container_width=True,
        )
        st.download_button(
            "Unduh ringkasan HbA1c (CSV)",
            data=make_csv(a1c_table),
            file_name="ringkasan_hba1c_diabetes.csv",
            mime="text/csv",
            use_container_width=True,
        )
    else:
        st.info("Masuk untuk mengunduh ringkasan CSV.")
