import csv
import hashlib
import io
import json
import os
import uuid
import psycopg2
from psycopg2.extras import RealDictCursor
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="Dashboard Analitik Big Data Medis — Diabetes",
    layout="wide",
)

FORBIDDEN_COLS = {"encounter_id", "patient_nbr"}
ALLOWED_CONTRIBUTORS = {"admin"}
USERS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users_db.json")

DEFAULT_AGES = [
    "[0-10)",
    "[10-20)",
    "[20-30)",
    "[30-40)",
    "[40-50)",
    "[50-60)",
    "[60-70)",
    "[70-80)",
    "[80-90)",
    "[90-100)",
]
DEFAULT_READMITS = ["<30", ">30", "NO"]
DEFAULT_A1C_CATS = ["Not Measured", "Norm", ">7", ">8"]

# Gaya modern glassmorphism dengan aksen pink lembut
st.markdown(
    """
    <style>
        .stApp {
            background: radial-gradient(circle at top left, rgba(244, 114, 182, 0.14), transparent 42%),
                        radial-gradient(circle at bottom right, rgba(236, 72, 153, 0.10), transparent 45%),
                        #0f1117;
        }
        .kpi-card {
            background: rgba(255, 255, 255, 0.04);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(244, 114, 182, 0.25);
            border-radius: 16px;
            padding: 18px 20px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
        }
        .kpi-label {
            font-size: 0.85rem;
            color: #f9a8d4;
            margin-bottom: 6px;
            font-weight: 500;
        }
        .kpi-value {
            font-size: 1.85rem;
            font-weight: 700;
            color: #ffffff;
            line-height: 1.15;
        }
        .role-badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 999px;
            font-size: 0.8rem;
            font-weight: 600;
            background: rgba(244, 114, 182, 0.18);
            color: #fbcfe8;
            border: 1px solid rgba(244, 114, 182, 0.4);
            margin-bottom: 10px;
        }
    </style>
    """,
    unsafe_allow_html=True,
)


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()


def load_users() -> dict:
    if os.path.exists(USERS_FILE):
        try:
            with open(USERS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def save_users(users: dict) -> None:
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def sanitize_rows(rows: list) -> list:
    return [{k: v for k, v in r.items() if k not in FORBIDDEN_COLS} for r in rows]


def can_add_data(username: str | None) -> bool:
    return bool(username and username.strip().lower() in ALLOWED_CONTRIBUTORS)


def get_database_url() -> str:
    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url:
        try:
            db_url = st.secrets["DATABASE_URL"]
        except Exception:
            db_url = ""
    if not db_url:
        raise ValueError("DATABASE_URL belum diatur di .streamlit/secrets.toml atau environment variable.")
    return db_url


@st.cache_data(ttl=300)
def fetch_all_tables():
    db_url = get_database_url()
    conn = psycopg2.connect(db_url)
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM agg_age_readmitted ORDER BY age, readmitted;")
            age_rows = sanitize_rows(cur.fetchall())

            cur.execute("SELECT * FROM agg_age_pattern_summary ORDER BY age;")
            pat_rows = sanitize_rows(cur.fetchall())

            cur.execute('SELECT * FROM agg_a1c_readmitted ORDER BY "A1Cresult_clean", readmitted;')
            a1c_rows = sanitize_rows(cur.fetchall())
    finally:
        conn.close()

    return age_rows, pat_rows, a1c_rows


def recompute_aggregates_in_db(conn) -> None:
    with conn.cursor() as cur:
        cur.execute("DELETE FROM agg_age_readmitted;")
        cur.execute(
            """
            INSERT INTO agg_age_readmitted (age, readmitted, encounter_count, pct_within_age_group)
            WITH counts AS (
                SELECT age, readmitted, COUNT(*)::bigint AS encounter_count
                FROM encounter_records_safe
                GROUP BY age, readmitted
            ),
            totals AS (
                SELECT age, SUM(encounter_count)::numeric AS age_total
                FROM counts
                GROUP BY age
            )
            SELECT
                c.age,
                c.readmitted,
                c.encounter_count,
                ROUND((c.encounter_count::numeric / NULLIF(t.age_total, 0)) * 100, 2) AS pct_within_age_group
            FROM counts c
            JOIN totals t ON c.age = t.age
            ORDER BY c.age, c.readmitted;
            """
        )

        cur.execute("DELETE FROM agg_age_pattern_summary;")
        cur.execute(
            """
            INSERT INTO agg_age_pattern_summary (
                age, total_encounters, readmit_lt30_count, readmit_gt30_count,
                no_readmit_count, mean_stay_days, mean_medications
            )
            SELECT
                age,
                COUNT(*)::bigint AS total_encounters,
                COUNT(*) FILTER (WHERE readmitted = '<30')::bigint AS readmit_lt30_count,
                COUNT(*) FILTER (WHERE readmitted = '>30')::bigint AS readmit_gt30_count,
                COUNT(*) FILTER (WHERE readmitted = 'NO')::bigint AS no_readmit_count,
                ROUND(AVG(time_in_hospital)::numeric, 2) AS mean_stay_days,
                ROUND(AVG(num_medications)::numeric, 2) AS mean_medications
            FROM encounter_records_safe
            GROUP BY age
            ORDER BY age;
            """
        )

        cur.execute("DELETE FROM agg_a1c_readmitted;")
        cur.execute(
            """
            INSERT INTO agg_a1c_readmitted ("A1Cresult_clean", readmitted, encounter_count)
            SELECT
                a1cresult_clean AS "A1Cresult_clean",
                readmitted,
                COUNT(*)::bigint AS encounter_count
            FROM encounter_records_safe
            GROUP BY a1cresult_clean, readmitted
            ORDER BY "A1Cresult_clean", readmitted;
            """
        )


def add_encounter_and_process(
    db_url: str,
    age: str,
    readmitted: str,
    time_in_hospital: int,
    a1c_clean: str,
    num_medications: int,
) -> None:
    conn = psycopg2.connect(db_url)
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO encounter_records_safe
                        (age, readmitted, time_in_hospital, a1cresult_clean, num_medications)
                    VALUES (%s, %s, %s, %s, %s);
                    """,
                    (age, readmitted, time_in_hospital, a1c_clean, num_medications),
                )
            recompute_aggregates_in_db(conn)
    finally:
        conn.close()


def rows_to_csv_bytes(rows: list) -> bytes:
    if not rows:
        return b""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


# Default: langsung masuk sebagai Viewer tanpa login
if "logged_in_user" not in st.session_state:
    st.session_state.logged_in_user = None

users_db = load_users()
current_user = st.session_state.logged_in_user
is_member = current_user is not None
is_contributor = can_add_data(current_user)

# --- SIDEBAR: AKUN (DAFTAR / LOGIN) & FILTER ---
with st.sidebar:
    st.markdown("### Akses & Peran")
    if is_member:
        role_label = "Kontributor Data (Terverifikasi)" if is_contributor else "Peneliti / Analis (Terverifikasi)"
        st.markdown(f'<div class="role-badge">{role_label}</div>', unsafe_allow_html=True)
        st.write(f"Akun: **{current_user}**")
        if is_contributor:
            st.caption("Hak tambah data otomatis & ekspor CSV aktif.")
        else:
            st.caption("Hak ekspor CSV aktif.")
        if st.button("Logout (Kembali ke Viewer)", use_container_width=True):
            st.session_state.logged_in_user = None
            st.rerun()
    else:
        st.markdown('<div class="role-badge">Viewer (Akses Publik)</div>', unsafe_allow_html=True)
        st.caption("Anda hanya dapat melihat visualisasi. Buat akun & login untuk mengunduh CSV.")

        tab_login, tab_signup = st.tabs(["Login", "Daftar Akun"])

        with tab_login:
            with st.form("form_login"):
                l_user = st.text_input("Username")
                l_pass = st.text_input("Password", type="password")
                if st.form_submit_button("Masuk", use_container_width=True):
                    key = l_user.strip().lower()
                    rec = users_db.get(key)
                    if rec and hash_password(l_pass, rec["salt"]) == rec["hash"]:
                        st.session_state.logged_in_user = rec["username"]
                        st.success("Berhasil login!")
                        st.rerun()
                    else:
                        st.error("Username atau password salah. Belum punya akun? Buka tab Daftar Akun.")

        with tab_signup:
            with st.form("form_signup"):
                s_user = st.text_input("Buat Username Baru")
                s_pass = st.text_input("Buat Password (min. 6 karakter)", type="password")
                s_pass2 = st.text_input("Ulangi Password", type="password")
                if st.form_submit_button("Daftar & Masuk", use_container_width=True):
                    clean_u = s_user.strip()
                    key = clean_u.lower()
                    if len(clean_u) < 3:
                        st.error("Username minimal 3 karakter.")
                    elif len(s_pass) < 6:
                        st.error("Password minimal 6 karakter.")
                    elif s_pass != s_pass2:
                        st.error("Konfirmasi password tidak cocok.")
                    elif key in users_db:
                        st.error("Username sudah terdaftar, silakan login atau gunakan nama lain.")
                    else:
                        salt = uuid.uuid4().hex
                        users_db[key] = {
                            "username": clean_u,
                            "salt": salt,
                            "hash": hash_password(s_pass, salt),
                        }
                        save_users(users_db)
                        st.session_state.logged_in_user = clean_u
                        st.success("Akun berhasil dibuat! Anda kini login.")
                        st.rerun()

# --- KONTEN UTAMA DASHBOARD ---
st.markdown("## Dashboard Analitik Big Data Medis — Pola Rentang Usia & Readmission")
st.caption(
    "Sumber data: Tabel agregasi aman di Supabase PostgreSQL (UCI Diabetes 130-US Hospitals). "
    "Ringkasan deskriptif historis; bukan dasar diagnosis klinis atau klaim kausalitas."
)

try:
    age_rows, pat_rows, a1c_rows = fetch_all_tables()
except Exception as e:
    st.error(f"Gagal terhubung ke Supabase: {e}")
    st.stop()

ages = sorted({r["age"] for r in age_rows}) or DEFAULT_AGES
readmits = sorted({r["readmitted"] for r in age_rows}) or DEFAULT_READMITS
a1c_cats = sorted({r["A1Cresult_clean"] for r in a1c_rows}) or DEFAULT_A1C_CATS

with st.sidebar:
    st.divider()
    st.markdown("### Filter Data")
    sel_ages = st.multiselect("Rentang Usia", ages, default=ages)
    sel_readmits = st.multiselect("Status Readmission", readmits, default=readmits)

# Form tambah data manual HANYA muncul untuk pengguna tertentu yang diizinkan
if is_contributor:
    st.markdown("### Input Data Encounter Baru (Otomatis Terolah)")
    st.caption(
        f"Mode kontributor aktif untuk **{current_user}**. Data yang disimpan langsung diolah "
        "otomatis ke tabel agregasi di Supabase dan memperbarui tampilan dashboard."
    )
    with st.form("form_tambah_data_otomatis", clear_on_submit=True):
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            in_age = st.selectbox("Rentang Usia", ages)
            in_readmit = st.selectbox("Status Readmission", readmits)
        with col_b:
            in_stay = st.number_input("Lama Rawat (Hari)", min_value=1, max_value=60, value=4, step=1)
            in_meds = st.number_input("Jumlah Obat", min_value=0, max_value=100, value=10, step=1)
        with col_c:
            in_a1c = st.selectbox("Kategori HbA1c", a1c_cats)

        submitted = st.form_submit_button("Simpan & Proses Otomatis", use_container_width=True)
        if submitted:
            try:
                active_db_url = get_database_url()
                add_encounter_and_process(
                    db_url=active_db_url,
                    age=in_age,
                    readmitted=in_readmit,
                    time_in_hospital=int(in_stay),
                    a1c_clean=in_a1c,
                    num_medications=int(in_meds),
                )
                fetch_all_tables.clear()
                st.success("Data tersimpan dan tabel agregasi telah diperbarui otomatis.")
                st.rerun()
            except Exception as err:
                st.error(f"Gagal memproses data otomatis: {err}")

f_age = [r for r in age_rows if r["age"] in sel_ages and r["readmitted"] in sel_readmits]
f_pat = [r for r in pat_rows if r["age"] in sel_ages]

total_enc = sum(int(r["encounter_count"]) for r in f_age)
readmit_lt30 = sum(int(r["readmit_lt30_count"]) for r in f_pat)
avg_stay = round(sum(float(r["mean_stay_days"]) for r in f_pat) / len(f_pat), 2) if f_pat else 0.0

k1, k2, k3 = st.columns(3)
with k1:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Total Encounter (Terfilter)</div>'
        f'<div class="kpi-value">{total_enc:,}</div></div>',
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Readmission &lt;30 Hari</div>'
        f'<div class="kpi-value">{readmit_lt30:,}</div></div>',
        unsafe_allow_html=True,
    )
with k3:
    st.markdown(
        f'<div class="kpi-card"><div class="kpi-label">Rata-Rata Lama Rawat (Hari)</div>'
        f'<div class="kpi-value">{avg_stay}</div></div>',
        unsafe_allow_html=True,
    )

st.write("")
palette = ["#f472b6", "#38bdf8", "#c084fc"]

c_left, c_right = st.columns(2)

with c_left:
    fig1 = go.Figure()
    for idx, status in enumerate(sel_readmits):
        sub = {r["age"]: int(r["encounter_count"]) for r in f_age if r["readmitted"] == status}
        fig1.add_bar(
            name=status,
            x=sel_ages,
            y=[sub.get(a, 0) for a in sel_ages],
            marker_color=palette[idx % len(palette)],
        )
    fig1.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(255,255,255,0.02)",
        barmode="group",
        title="Jumlah Encounter per Rentang Usia & Readmission",
        xaxis_title="Rentang Usia",
        yaxis_title="Jumlah Encounter",
        margin=dict(t=48, b=40, l=40, r=20),
    )
    st.plotly_chart(fig1, use_container_width=True)

with c_right:
    fig2 = go.Figure()
    for idx, status in enumerate(sel_readmits):
        sub = {r["age"]: float(r["pct_within_age_group"]) for r in f_age if r["readmitted"] == status}
        fig2.add_bar(
            name=status,
            x=sel_ages,
            y=[sub.get(a, 0.0) for a in sel_ages],
            marker_color=palette[idx % len(palette)],
        )
    fig2.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(255,255,255,0.02)",
        barmode="stack",
        title="Proporsi (%) Status Readmission per Rentang Usia",
        xaxis_title="Rentang Usia",
        yaxis_title="Persentase (%)",
        margin=dict(t=48, b=40, l=40, r=20),
    )
    st.plotly_chart(fig2, use_container_width=True)

st.markdown("### Ringkasan Pola per Rentang Usia")
st.dataframe(f_pat, use_container_width=True)

st.markdown("### Distribusi Hasil HbA1c vs Status Readmission")
fig3 = go.Figure()
for idx, status in enumerate(sel_readmits):
    sub = {r["A1Cresult_clean"]: int(r["encounter_count"]) for r in a1c_rows if r["readmitted"] == status}
    fig3.add_bar(
        name=status,
        x=a1c_cats,
        y=[sub.get(c, 0) for c in a1c_cats],
        marker_color=palette[idx % len(palette)],
    )
fig3.update_layout(
    template="plotly_dark",
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(255,255,255,0.02)",
    barmode="group",
    title="Encounter Berdasarkan Kategori HbA1c & Readmission",
    xaxis_title="Kategori HbA1c",
    yaxis_title="Jumlah Encounter",
    margin=dict(t=48, b=40, l=40, r=20),
)
st.plotly_chart(fig3, use_container_width=True)

# Bagian bawah khusus pengguna terdaftar (Viewer tidak melihat tombol unduh maupun form input)
if is_member:
    st.divider()
    st.download_button(
        label="Unduh Ringkasan Pola Usia (CSV Aman)",
        data=rows_to_csv_bytes(f_pat),
        file_name="pola_rentang_usia_diabetes.csv",
        mime="text/csv",
    )