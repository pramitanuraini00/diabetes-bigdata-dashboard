from __future__ import annotations

import csv
import hashlib
import hmac
import io
import os
import secrets
from collections import defaultdict
from contextlib import closing
from typing import Any

import plotly.graph_objects as go
import psycopg2
from psycopg2.extras import RealDictCursor
import streamlit as st

st.set_page_config(page_title="Diabetes Data Insight | Dashboard Analitik", page_icon="🩺", layout="wide")
SOURCE_ROWS = 101_766  # Ukuran dataset publik UCI, bukan hasil verifikasi database.
AGES = [f"[{i}-{i+10})" for i in range(0, 100, 10)]
STATUSES = ["<30", ">30", "NO"]
A1C = ["Not Measured", "Norm", ">7", ">8"]
COLORS = {"<30": "#F472B6", ">30": "#38BDF8", "NO": "#A78BFA"}
SOURCE_URL = "https://archive.ics.uci.edu/dataset/296/diabetes+130-us+hospitals+for+years+1999-2008"

st.markdown("""
<style>
.stApp {background: #0B1020; color: #E5E7EB;}
[data-testid="stSidebar"] {background: #11182B;}
.block-container {padding-top: 2rem; max-width: 1500px;}
.hero {padding: 1.4rem; border: 1px solid #334155; border-radius: 18px;
background: linear-gradient(115deg, #302139, #14283B); margin-bottom: 1rem;}
.hero h1 {color: #F8FAFC; margin: .3rem 0;}
.hero p {color: #CBD5E1; margin: 0;}
.hero small {color: #F9A8D4; font-weight: 700; letter-spacing: .12em;}
div[data-testid="stMetric"] {background: #121C31; border: 1px solid #2A3650;
padding: 14px; border-radius: 14px;}
div[data-testid="stMetricLabel"] {color: #AAB6CC;}
div[data-testid="stMetricValue"] {color: #F8FAFC;}
</style>
""", unsafe_allow_html=True)


def get_connection():
    url = os.environ.get("DATABASE_URL")
    if not url:
        try:
            url = st.secrets["DATABASE_URL"]
        except Exception:
            url = None
    if not url:
        raise RuntimeError("Database belum dikonfigurasi.")
    return psycopg2.connect(url, connect_timeout=12)


def hash_password(password: str, salt_hex: str) -> str:
    # Pertahankan format hash lama agar akun yang ada tetap dapat digunakan.
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 310_000).hex()


def register_user(username: str, password: str) -> tuple[bool, str]:
    username = username.strip()
    if not 3 <= len(username) <= 40 or not username.replace("_", "").replace("-", "").isalnum():
        return False, "Username 3–40 karakter: huruf, angka, garis bawah atau tanda hubung."
    if not 8 <= len(password) <= 256:
        return False, "Password harus 8–256 karakter."
    salt = secrets.token_hex(16)
    try:
        with closing(get_connection()) as conn, conn:
            with conn.cursor() as cur:
                cur.execute("INSERT INTO dashboard_users (username, username_key, salt, password_hash) VALUES (%s,%s,%s,%s) ON CONFLICT (username_key) DO NOTHING RETURNING username;",
                            (username, username.lower(), salt, hash_password(password, salt)))
                inserted = cur.fetchone()
        return (True, username) if inserted else (False, "Username sudah digunakan.")
    except Exception:
        return False, "Registrasi gagal. Hubungi pengelola dashboard."


def authenticate_user(username: str, password: str) -> tuple[bool, str]:
    if not username.strip() or not password or len(username) > 40 or len(password) > 256:
        return False, "Username atau password tidak sesuai."
    try:
        with closing(get_connection()) as conn, conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT username, salt, password_hash FROM dashboard_users WHERE username_key = %s LIMIT 1;", (username.strip().lower(),))
                record = cur.fetchone()
        salt = record["salt"] if record else "0" * 32
        candidate = hash_password(password, salt)
        if record and hmac.compare_digest(candidate, record["password_hash"]):
            return True, record["username"]
        return False, "Username atau password tidak sesuai."
    except Exception:
        return False, "Login gagal. Hubungi pengelola dashboard."


@st.cache_data(ttl=300, show_spinner="Mengambil ringkasan dari Supabase...")
def fetch_dashboard_data():
    queries = {
        "age": "SELECT * FROM agg_age_readmitted;",
        "pattern": "SELECT * FROM agg_age_pattern_summary;",
        "a1c": "SELECT * FROM agg_a1c_readmitted;",
    }
    result = {}
    with closing(get_connection()) as conn, conn:
        conn.set_session(readonly=True, isolation_level="REPEATABLE READ")
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            for key, query in queries.items():
                cur.execute(query)
                result[key] = [dict(row) for row in cur.fetchall()]
    return result


def count(value):
    # Tolak nilai kosong, negatif, atau pecahan: jumlah encounter harus bilangan bulat.
    if value is None or isinstance(value, bool):
        raise ValueError("Jumlah encounter tidak valid.")
    n = int(value)
    if n < 0 or float(value) != n:
        raise ValueError("Jumlah encounter tidak valid.")
    return n


def mean(value):
    if value is None:
        return None
    import math
    n = float(value)
    if not math.isfinite(n) or n < 0:
        raise ValueError("Rata-rata tidak valid.")
    return n


def ordered(values, preferred):
    values = set(values)
    return [v for v in preferred if v in values] + sorted(values - set(preferred))


def label(value):
    if value is None or not str(value).strip():
        raise ValueError("Kategori kosong.")
    return str(value)


def prepare(raw):
    age = defaultdict(dict)
    a1c = defaultdict(dict)
    pattern = {}
    for key, field, target in (("age", "age", age), ("a1c", "A1Cresult_clean", a1c)):
        for row in raw[key]:
            category, status = label(row[field]), label(row["readmitted"])
            if status not in STATUSES or status in target[category]:
                raise ValueError("Status tidak dikenal atau kombinasi agregasi duplikat.")
            target[category][status] = count(row["encounter_count"])
    for row in raw["pattern"]:
        category = label(row["age"])
        if category in pattern:
            raise ValueError("Kelompok usia duplikat.")
        pattern[category] = (count(row["total_encounters"]), mean(row["mean_stay_days"]), mean(row["mean_medications"]))
    return dict(age), dict(a1c), pattern


def total(groups):
    return sum(sum(statuses.values()) for statuses in groups.values())


def rate(numerator, denominator):
    return 100 * numerator / denominator if denominator else None


def weighted_mean(pattern, ages, index):
    rows = [pattern[a] for a in ages if a in pattern and pattern[a][index] is not None]
    denom = sum(r[0] for r in rows)
    return sum(r[0] * r[index] for r in rows) / denom if denom else None


def fmt(n):
    return "—" if n is None else f"{n:,}".replace(",", ".")


def decimal(n, suffix=""):
    return "—" if n is None else f"{n:.2f}".replace(".", ",") + suffix


def csv_bytes(rows):
    if not rows:
        return "Tidak ada data\n".encode("utf-8-sig")
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8-sig")


def bar_chart(groups, categories, statuses, title, x_title, percent=False):
    fig = go.Figure()
    for status in statuses:
        ys = [groups.get(cat, {}).get(status, 0) for cat in categories]
        if percent:
            ys = [rate(y, sum(groups.get(cat, {}).get(s, 0) for s in statuses)) for cat, y in zip(categories, ys)]
        fig.add_bar(name=status, x=categories, y=ys, marker_color=COLORS.get(status),
                    hovertemplate="%{x}<br>%{y:.2f}%<extra>%{fullData.name}</extra>" if percent else "%{x}<br>%{y:,} encounter<extra>%{fullData.name}</extra>")
    fig.update_layout(title=title, xaxis_title=x_title, yaxis_title="Proporsi (%)" if percent else "Jumlah encounter",
                      barmode="stack" if percent else "group", template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)",
                      plot_bgcolor="rgba(18,28,49,.45)", height=390, margin=dict(l=18,r=18,t=65,b=35),
                      legend=dict(orientation="h", y=1.02, yanchor="bottom"))
    if percent:
        fig.update_yaxes(range=[0, 100])
    st.plotly_chart(fig, use_container_width=True)

if "user" not in st.session_state:
    st.session_state.user = None

if st.session_state.user != "medis_rs":
    st.session_state.user = None

with st.sidebar:
    st.title("Diabetes Data Insight")
    st.caption("Dashboard analitik historis")

    if st.session_state.user:
        st.success("Login sebagai pihak medis")

        if st.button("Keluar", use_container_width=True):
            st.session_state.user = None
            st.rerun()

    else:
        view, login = st.tabs(["View", "Login Medis"])

        with view:
            st.info("Anda mengakses dashboard sebagai pengunjung.")
            st.write("Grafik dan statistik dapat dilihat tanpa login.")
            st.caption("Unduhan CSV khusus pihak medis.")

        with login:
            with st.form("login_form"):
                username = st.text_input("Username")
                password = st.text_input("Password", type="password")
                submitted = st.form_submit_button(
                    "Masuk", use_container_width=True
                )

            if submitted:
                if username.strip().lower() == "medis_rs":
                    ok, msg = authenticate_user(username, password)

                    if ok and msg == "medis_rs":
                        st.session_state.user = msg
                        st.rerun()
                    else:
                        st.error(msg)
                else:
                    st.error("Akun tidak memiliki hak akses.")

    st.divider()
    st.caption("Akses unduhan khusus pihak medis.")

st.markdown("""<div class="hero"><small>MEDICAL BIG DATA ANALYTICS</small><h1>Pola Pelayanan Pasien Diabetes</h1><p>Distribusi episode pelayanan, readmission, lama rawat dan HbA1c — Diabetes 130-US Hospitals (1999–2008).</p></div>""", unsafe_allow_html=True)

try:
    raw = fetch_dashboard_data()
    age, a1c, pattern = prepare(raw)
except Exception:
    st.error("Data analitik tidak dapat dimuat atau formatnya tidak valid. Hubungi pengelola untuk memeriksa koneksi dan tabel Supabase.")
    st.stop()
if not age or not a1c or not pattern:
    st.warning("Salah satu tabel agregasi kosong. Ringkasan belum dapat ditampilkan secara lengkap.")
    st.stop()

age_total, a1c_total = total(age), total(a1c)
pattern_total = sum(row[0] for row in pattern.values())
ages = ordered(age, AGES)
categories = ordered(a1c, A1C)

st.subheader("1. Audit jumlah data")
k1, k2, k3, k4 = st.columns(4)
k1.metric("Dataset sumber (UCI)", fmt(SOURCE_ROWS))
k2.metric("Encounter di agregasi usia", fmt(age_total))
k3.metric("Baris agregasi usia–status", fmt(len(raw["age"])))
k4.metric("Selisih jumlah vs sumber", fmt(SOURCE_ROWS - age_total))
st.caption("Dataset sumber adalah angka referensi publik. Jumlah encounter di database dihitung dari SUM(encounter_count), bukan COUNT(*) atas tabel ringkasan. Selisih jumlah tidak otomatis menunjukkan data hilang; perlu audit preprocessing.")
audit = [
    {"Tabel Supabase": "agg_age_readmitted", "Baris ringkasan": len(raw["age"]), "Total encounter": age_total},
    {"Tabel Supabase": "agg_age_pattern_summary", "Baris ringkasan": len(raw["pattern"]), "Total encounter": pattern_total},
    {"Tabel Supabase": "agg_a1c_readmitted", "Baris ringkasan": len(raw["a1c"]), "Total encounter": a1c_total},
]
with st.expander("Validasi agregasi dan penjelasan jumlah baris", expanded=True):
    st.table(audit)
    mismatched = [a for a in set(age) | set(pattern) if a not in age or a not in pattern or sum(age[a].values()) != pattern[a][0]]
    mismatched_status = [s for s in STATUSES if sum(v.get(s, 0) for v in age.values()) != sum(v.get(s, 0) for v in a1c.values())]
    if age_total == pattern_total == a1c_total and not mismatched and not mismatched_status:
        st.success("Jumlah pada ketiga ringkasan konsisten; jumlah per usia dan per status juga cocok pada tabel yang dapat dibandingkan.")
    else:
        st.warning("Agregasi tidak sepenuhnya konsisten. Periksa cakupan dan preprocessing sebelum membandingkan hasil antar tabel.")
        if mismatched:
            st.write("Kelompok usia berbeda:", ", ".join(sorted(mismatched)))
        if mismatched_status:
            st.write("Jumlah status berbeda:", ", ".join(mismatched_status))
    if age_total == SOURCE_ROWS:
        st.info("Total agregasi usia sama dengan jumlah baris sumber. Kesamaan total bukan bukti bahwa semua baris individual dipertahankan tanpa duplikasi.")
    else:
        st.warning("Jumlah encounter agregasi usia berbeda dari jumlah referensi UCI. Periksa catatan proses cleaning dan pengisian database.")
    st.write(f"Tabel usia–status berisi {len(raw['age'])} kombinasi yang tersimpan. Setiap kombinasi menyimpan jumlah encounter, sehingga baris ringkasan tidak sama dengan jumlah encounter atau pasien unik. Maksimum teoritis untuk 10 kelompok usia dan 3 status adalah 30 kombinasi.")


def reset_filters():
    for key in ("age_filter", "readmit_filter", "a1c_filter", "a1c_status_filter"):
        st.session_state.pop(key, None)


with st.sidebar:
    st.subheader("Filter analisis usia")
    st.caption("Filter usia memengaruhi indikator usia dan lama rawat; status hanya memengaruhi grafik distribusi dan hitungan terpilih.")
    st.button("Atur ulang seluruh filter", on_click=reset_filters, use_container_width=True)
    selected_ages = st.multiselect("Rentang usia", ages, default=ages, key="age_filter")
    selected_statuses = st.multiselect("Status readmission (grafik usia)", STATUSES, default=STATUSES, key="readmit_filter")
    st.subheader("Filter analisis HbA1c")
    st.caption("Bagian ini berdiri sendiri karena tabel HbA1c tidak memuat usia.")
    selected_a1c = st.multiselect("Kategori HbA1c", categories, default=categories, key="a1c_filter")
    a1c_statuses = st.multiselect("Status readmission (grafik HbA1c)", STATUSES, default=STATUSES, key="a1c_status_filter")

age_summary = []
a1c_summary = []
st.subheader("2. Analisis kelompok usia")
if not selected_ages:
    st.info("Pilih minimal satu kelompok usia.")
else:
    cohort = sum(sum(age[a].values()) for a in selected_ages)
    early = sum(age[a].get("<30", 0) for a in selected_ages)
    selected_count = sum(age[a].get(s, 0) for a in selected_ages for s in selected_statuses)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Encounter (semua status)", fmt(cohort))
    k2.metric("Readmission <30 hari", fmt(early))
    k3.metric("Proporsi readmission <30", decimal(rate(early, cohort), "%"))
    k4.metric("Rata-rata lama rawat", decimal(weighted_mean(pattern, selected_ages, 1), " hari"))
    st.caption("Indikator menggunakan semua status pada usia terpilih; penyebut proporsi tidak berubah ketika filter status grafik dipersempit. Rata-rata lama rawat berbobot jumlah encounter pada tabel pola usia, dengan asumsi mean tiap kelompok dihitung dari seluruh encounter kelompok tersebut.")
    st.write("Encounter sesuai filter usia dan status grafik:", fmt(selected_count))
    if selected_statuses and selected_count:
        c1, c2 = st.columns(2)
        with c1:
            bar_chart(age, selected_ages, selected_statuses, "Distribusi encounter berdasarkan usia", "Kelompok usia")
        with c2:
            bar_chart(age, selected_ages, selected_statuses, "Komposisi status dalam filter grafik", "Kelompok usia", percent=True)
    else:
        st.info("Tidak ada encounter untuk kombinasi filter grafik usia.")
    for a in selected_ages:
        n = sum(age[a].values())
        p = pattern.get(a, (0, None, None))
        age_summary.append({"Rentang usia": a, "Encounter semua status": n,
                            "Encounter status terpilih": sum(age[a].get(s, 0) for s in selected_statuses),
                            "Readmission <30 hari": age[a].get("<30", 0),
                            "Proporsi <30 (%)": rate(age[a].get("<30", 0), n),
                            "Rata-rata lama rawat (hari)": p[1], "Rata-rata jumlah obat": p[2]})
    valid = [r for r in age_summary if r["Encounter semua status"] > 0]
    if valid:
        high_n = max(valid, key=lambda r: r["Encounter semua status"])
        high_r = max(valid, key=lambda r: r["Proporsi <30 (%)"])
        st.markdown("**Temuan berdasarkan filter usia (semua status)**")
        c1, c2 = st.columns(2)
        c1.metric("Kelompok encounter terbanyak", high_n["Rentang usia"], help=f"{fmt(high_n['Encounter semua status'])} encounter")
        c1.caption(f"{fmt(high_n['Encounter semua status'])} encounter; bukan jumlah pasien unik atau prevalensi diabetes.")
        c2.metric("Proporsi readmission <30 tertinggi", high_r["Rentang usia"], help=decimal(high_r["Proporsi <30 (%)"], "%"))
        c2.caption(f"{decimal(high_r['Proporsi <30 (%)'], '%')} ({fmt(high_r['Readmission <30 hari'])} dari {fmt(high_r['Encounter semua status'])} encounter). Kelompok dengan sampel kecil perlu ditafsirkan hati-hati.")
    st.table(age_summary)    
    fig = go.Figure()
    fig.add_bar(x=selected_ages, y=[pattern.get(a, (0,None,None))[1] for a in selected_ages], marker_color="#38BDF8", name="Lama rawat")
    fig.update_layout(title="Rata-rata lama rawat menurut usia (semua status)", xaxis_title="Kelompok usia", yaxis_title="Hari", template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", height=350)
    st.plotly_chart(fig, use_container_width=True)

st.subheader("3. Analisis hasil pemeriksaan HbA1c")
st.caption("Analisis ini tidak mengikuti filter usia karena tabel agregasi HbA1c tidak menyimpan usia. Proporsi dihitung terhadap seluruh status pada kategori yang dipilih.")
not_measured = sum(a1c.get("Not Measured", {}).values())
c1, c2, c3 = st.columns(3)
c1.metric("Total encounter tabel HbA1c", fmt(a1c_total))
c2.metric("HbA1c tidak tercatat (seluruh data)", fmt(not_measured))
c3.metric("Proporsi HbA1c tidak tercatat", decimal(rate(not_measured, a1c_total), "%"))
if selected_a1c:
    n_selected = sum(a1c[c].get(s, 0) for c in selected_a1c for s in a1c_statuses)
    st.write("Encounter sesuai filter grafik HbA1c:", fmt(n_selected))
    if a1c_statuses and n_selected:
        bar_chart(a1c, selected_a1c, a1c_statuses, "Distribusi HbA1c dan readmission", "Kategori HbA1c")
    else:
        st.info("Tidak ada encounter untuk kombinasi filter grafik HbA1c.")
    for c in selected_a1c:
        n = sum(a1c[c].values())
        a1c_summary.append({"Kategori HbA1c": c, "Encounter semua status": n, "Encounter status terpilih": sum(a1c[c].get(s,0) for s in a1c_statuses),
                            "Readmission <30": a1c[c].get("<30", 0), "Readmission >30": a1c[c].get(">30", 0), "Readmission NO": a1c[c].get("NO", 0),
                            "Proporsi <30 (%)": rate(a1c[c].get("<30",0), n)})
    # st.table membaca ">" sebagai format kutipan, jadi tanda itu di-escape khusus untuk tampilan (CSV tetap ">7").
    st.table([{**r, "Kategori HbA1c": r["Kategori HbA1c"].replace(">", "\\>")} for r in a1c_summary])
else:
    st.info("Pilih minimal satu kategori HbA1c.")

st.subheader("4. Kesimpulan")
# Dihitung dari seluruh data (tidak mengikuti filter), jadi kesimpulan selalu konsisten dengan database.
all_ages = [a for a in AGES if a in age]
n_all = total(age)
r30_all = sum(age[a].get("<30", 0) for a in all_ages)
r30p_all = sum(age[a].get(">30", 0) for a in all_ages)
top_age = max(all_ages, key=lambda a: sum(age[a].values()))
older = [a for a in all_ages if int(a[1:].split("-")[0]) >= 50]
share_older = rate(sum(sum(age[a].values()) for a in older), n_all)
los = {a: pattern[a][1] for a in all_ages if a in pattern and pattern[a][1] is not None}
young, old = min(los, key=lambda a: los[a]), max(los, key=lambda a: los[a])
measured = [c for c in a1c if c != "Not Measured"]
a1c_rates = {c: rate(a1c[c].get("<30", 0), sum(a1c[c].values())) for c in measured}
st.markdown(f"""
1. **Readmission cukup sering terjadi.** Dari {fmt(n_all)} encounter, {decimal(rate(r30_all, n_all), "%")} diikuti rawat inap ulang dalam 30 hari dan {decimal(rate(r30p_all, n_all), "%")} setelah lebih dari 30 hari.
2. **Pelayanan didominasi pasien usia lanjut.** {decimal(share_older, "%")} encounter berasal dari pasien berusia 50 tahun ke atas, terbanyak pada kelompok {top_age}.
3. **Lama rawat meningkat seiring usia**, dari {decimal(los[young], " hari")} pada kelompok {young} menjadi {decimal(los[old], " hari")} pada kelompok {old}.
4. **Pemeriksaan HbA1c sangat jarang dilakukan.** {decimal(rate(not_measured, a1c_total), "%")} encounter tidak memiliki hasil HbA1c, padahal tes ini menjadi dasar menilai kontrol gula darah pasien diabetes.
5. **Pada encounter yang diperiksa, readmission <30 hari antarkategori HbA1c relatif mirip** ({decimal(min(a1c_rates.values()), "%")}–{decimal(max(a1c_rates.values()), "%")}), sehingga hasil HbA1c saja belum membedakan risiko readmission.
""")
st.caption("Catatan: angka dihitung per encounter, sehingga pasien yang dirawat berulang kali terhitung lebih dari sekali. "
           "Perbandingan antarkelompok usia perlu dibaca hati-hati. Analisis bersifat deskriptif, bukan sebab-akibat.")

st.subheader("5. Metodologi dan keterbatasan")
with st.expander("Sumber, arsitektur, dan cara membaca dashboard", expanded=True):
    st.markdown(f"""
**Sumber:** [Diabetes 130-US Hospitals for Years 1999–2008 (UCI)]({SOURCE_URL}). Dataset historis berisi 101.766 encounter pelayanan. Satu pasien dapat memiliki lebih dari satu encounter.

**Arsitektur:** Dataset sumber → preprocessing dan agregasi (dilakukan sebelum dashboard) → PostgreSQL/Supabase → Python/Streamlit → visualisasi Plotly. Dashboard membaca tiga tabel ringkasan; kode cleaning dan data mentah belum disertakan di repository ini.

**Interpretasi:** `<30` berarti readmission kurang dari 30 hari, `>30` lebih dari 30 hari menurut kategori sumber, dan `NO` tidak tercatat readmission. `Not Measured` bukan nilai HbA1c normal. Proporsi = jumlah encounter pada kategori / total encounter dalam kelompok × 100%.

**Keterbatasan:** Data historis, analisis deskriptif, tidak membuktikan sebab-akibat, tidak menunjukkan prevalensi diabetes pada populasi umum, dan tidak dapat digunakan untuk diagnosis. Filter usia dan HbA1c terpisah karena dimensi gabungan tidak tersedia. Pemrosesan real-time dan skalabilitas terdistribusi belum dibuktikan. Validasi total agregasi bukan validasi data mentah.

**Privasi:** Dashboard menampilkan ringkasan agregat, bukan identitas pasien. Kredensial database diambil dari konfigurasi lingkungan atau Streamlit Secrets. Unduhan ringkasan memerlukan login; ini bukan klaim bahwa sistem telah lulus audit keamanan.
""")

st.divider()
st.subheader("Unduh hasil analisis")
if st.session_state.user:
    c1, c2 = st.columns(2)
    c1.download_button("Unduh ringkasan usia (CSV)", csv_bytes(age_summary), "ringkasan_analitik_diabetes.csv", "text/csv", disabled=not age_summary, use_container_width=True)
    c2.download_button("Unduh ringkasan HbA1c (CSV)", csv_bytes(a1c_summary), "ringkasan_hba1c_diabetes.csv", "text/csv", disabled=not a1c_summary, use_container_width=True)
else:
    st.info("Masuk untuk mengunduh ringkasan CSV.")
st.caption("Proyek Analitik Big Data · Data historis, bukan alat diagnosis medis.")
