# elektronik_delil_dashboard_wifi_anomali_v2.py
"""
Elektronik Delil Dashboard (Streamlit) - Geliştirilmiş
- Windows Event Log'lardan belirli EventIDleri çeker
- Wi-Fi profilleri ve son bağlantı zamanı listelenir
- Her olay türü için ayrı grafik ve açıklama
- Anomali tespiti: yorumlu ve tablo + grafik
- CSV/Excel rapor ihracatı geri eklendi
"""

import os
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import streamlit as st

# Windows-only import
try:
    import win32evtlog
    import win32security
except Exception:
    win32evtlog = None
    win32security = None

# ---------- Ayarlar ----------
CSV_FILE = "elektronik_delil_kayitlari.csv"
POLL_INTERVAL_SECONDS = 10
MAX_FETCH = 5000

OTURUM_IDLER = [4624, 4625, 4634, 4672]
PROGRAM_IDLER = [4688, 4689]
USB_IDLER = [20001, 20002, 12, 13]
DEFAULT_LOGS = {
    "Security": OTURUM_IDLER + PROGRAM_IDLER,
    "System": USB_IDLER
}

PASTEL_COLORS = ["#d6b3ff", "#f7c6d9", "#ffdca8", "#cde6f7", "#c7f7d6"]

# ---------- Yardımcı Fonksiyonlar ----------
def ensure_csv_exists():
    if not os.path.exists(CSV_FILE):
        df = pd.DataFrame(columns=["Tarih","EventLog","EventID","Kaynak","Kullanici_SID","Kullanici_Adi","Mesaj","Olay_Turu"])
        df.to_csv(CSV_FILE,index=False,encoding="utf-8-sig")

def lookup_user_from_sid(sid):
    try:
        if sid is None:
            return ""
        name, domain, _type = win32security.LookupAccountSid(None,sid)
        return f"{domain}\\{name}"
    except:
        try:
            return str(sid)
        except:
            return ""

def parse_event_message(evt):
    try:
        return win32evtlog.EvtFormatMessage(evt,0)
    except:
        return f"ID {getattr(evt,'EventID','')} - Source: {getattr(evt,'SourceName','')}"

def read_windows_events(log_name="Security",event_ids=None,max_records=MAX_FETCH):
    if win32evtlog is None:
        raise RuntimeError("pywin32 yüklenmemiş veya bu sistem Windows değil.")
    if event_ids is None:
        event_ids=[]
    records=[]
    hand=None
    try:
        hand=win32evtlog.OpenEventLog(None,log_name)
        flags=win32evtlog.EVENTLOG_BACKWARDS_READ|win32evtlog.EVENTLOG_SEQUENTIAL_READ
        read_count=0
        while True:
            events=win32evtlog.ReadEventLog(hand,flags,0,200)
            if not events:
                break
            for e in events:
                read_count+=1
                event_id=int(e.EventID&0xFFFF)
                if event_ids and event_id not in event_ids:
                    continue
                zaman=getattr(e,"TimeGenerated",None)
                try:
                    zaman=datetime.fromtimestamp(time.mktime(zaman.timetuple()))
                except:
                    zaman=datetime.now()
                mesaj=""
                try:
                    mesaj=parse_event_message(e)
                except:
                    mesaj=getattr(e,"SourceName","")
                sid=getattr(e,"Sid",None)
                kay_kisi=lookup_user_from_sid(sid) if sid is not None else ""
                kaynak=getattr(e,"SourceName","")
                if event_id in OTURUM_IDLER:
                    olay_turu="Oturum"
                elif event_id in PROGRAM_IDLER:
                    olay_turu="Program"
                elif event_id in USB_IDLER:
                    olay_turu="USB"
                else:
                    olay_turu="Diğer"
                records.append({
                    "Tarih":zaman.strftime("%Y-%m-%d %H:%M:%S"),
                    "EventLog":log_name,
                    "EventID":event_id,
                    "Kaynak":kaynak,
                    "Kullanici_SID":str(sid) if sid else "",
                    "Kullanici_Adi":kay_kisi,
                    "Mesaj":str(mesaj).strip(),
                    "Olay_Turu":olay_turu
                })
                if read_count>=max_records:
                    break
            if read_count>=max_records:
                break
    finally:
        if hand:
            try: win32evtlog.CloseEventLog(hand)
            except: pass
    if records:
        return pd.DataFrame(records)
    else:
        return pd.DataFrame(columns=["Tarih","EventLog","EventID","Kaynak","Kullanici_SID","Kullanici_Adi","Mesaj","Olay_Turu"])

def get_wifi_profiles():
    """Wi-Fi profilleri ve son bağlantı zamanı"""
    profiles=[]
    try:
        result=subprocess.run(["netsh","wlan","show","profiles"],capture_output=True,text=True)
        profile_names=re.findall(r"All User Profile\s*:\s*(.*)",result.stdout)
        for name in profile_names:
            name=name.strip()
            # Son bağlantı zamanı alınması
            try:
                res2=subprocess.run(["netsh","wlan","show","profile",name,"key=clear"],capture_output=True,text=True)
                last_conn_match=re.search(r"Last connected\s*:\s*(.*)",res2.stdout)
                last_conn=last_conn_match.group(1) if last_conn_match else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            except:
                last_conn=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            profiles.append({
                "Tarih":last_conn,
                "EventLog":"Wi-Fi",
                "EventID":"",
                "Kaynak":name,
                "Kullanici_SID":"",
                "Kullanici_Adi":"",
                "Mesaj":"Wi-Fi Bağlantısı",
                "Olay_Turu":"Wi-Fi"
            })
    except:
        pass
    return pd.DataFrame(profiles)

def append_to_csv(df_new):
    ensure_csv_exists()
    if df_new is None or df_new.empty:
        return
    df_new.to_csv(CSV_FILE,mode="a",header=False,index=False,encoding="utf-8-sig")

def load_csv_data():
    ensure_csv_exists()
    try:
        df=pd.read_csv(CSV_FILE,parse_dates=["Tarih"])
    except:
        df=pd.read_csv(CSV_FILE)
        df["Tarih"]=pd.to_datetime(df["Tarih"],errors="coerce")
    return df

# ---------- Streamlit UI ----------
st.set_page_config(page_title="Elektronik Delil Dashboard",layout="wide",initial_sidebar_state="expanded")
st.markdown("""
<style>
.reportview-container { background: linear-gradient(180deg,#fbfbfc 0%,#faf7ff 100%); }
.sidebar .sidebar-content { background: linear-gradient(180deg,#f7f1fb,#fff); }
.stButton>button, .stDownloadButton>button { border-radius:8px; border:none; padding:8px 10px; }
</style>
""",unsafe_allow_html=True)

st.title("Windows Olay ve Bağlantı İzleme Dashboard")
st.markdown("Windows Event Log'larını, USB ve Wi-Fi profillerini çekip interaktif analiz sağlar. Anomali tespiti ve grafikler yorumludur.")

# ---------- Sidebar ----------
with st.sidebar:
    st.header("Kontroller")
    if st.button("Şimdi Logları Çek (Fetch Now)"):
        all_parts=[]
        for logn, ids in DEFAULT_LOGS.items():
            try:
                df_f=read_windows_events(log_name=logn,event_ids=ids,max_records=MAX_FETCH)
                if not df_f.empty:
                    all_parts.append(df_f)
            except Exception as e:
                st.error(f"{logn} okunamadı: {e}")
        df_wifi=get_wifi_profiles()
        if not df_wifi.empty:
            all_parts.append(df_wifi)
        if all_parts:
            df_total=pd.concat(all_parts,ignore_index=True)
            append_to_csv(df_total)
            st.success(f"{len(df_total)} yeni kayıt çekildi ve CSV'ye eklendi.")
        else:
            st.info("Yeni uygun event bulunamadı.")

    polling=st.checkbox("Gerçek Zamanlı Polling Başlat",value=False)
    # polling kodu arka planda (USB+Event) kullanılabilir

    st.markdown("---")
    st.header("Filtreler")
    event_type_options=st.multiselect("Olay Türleri",options=["Oturum","Program","USB","Wi-Fi","Diğer"],default=["Oturum","Program","USB","Wi-Fi","Diğer"])
    user_filter=st.text_input("Kullanıcı filtre (DOMAIN\\user veya kısmi)",value="")
    days_back=st.slider("Son kaç gün gösterilsin?",min_value=1,max_value=90,value=14)
    min_date=datetime.now()-timedelta(days=days_back)

    st.markdown("---")
    st.header("Rapor / İndirme")
    if st.button("CSV Olarak İndir"):
        df_all=load_csv_data()
        st.download_button("CSV İndir",data=df_all.to_csv(index=False,encoding="utf-8-sig"),file_name=CSV_FILE,mime="text/csv")
    if st.button("Excel Olarak İndir"):
        df_all=load_csv_data()
        excel_path="elektronik_delil_kayitlari.xlsx"
        df_all.to_excel(excel_path,index=False)
        with open(excel_path,"rb") as f:
            st.download_button("Excel İndir",data=f,file_name=excel_path,mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

# ---------- Dashboard ----------
df=load_csv_data()
if df.empty:
    st.warning("Henüz kayıt yok. 'Şimdi Logları Çek' butonuna bas veya polling başlat.")
else:
    df["Tarih"]=pd.to_datetime(df["Tarih"],errors="coerce")
    df_filtered=df[df["Tarih"]>=min_date]
    if user_filter.strip():
        df_filtered=df_filtered[df_filtered["Kullanici_Adi"].str.contains(user_filter,case=False,na=False)]
    if event_type_options:
        df_filtered=df_filtered[df_filtered["Olay_Turu"].isin(event_type_options)]

    # ---------- Özet ----------
    st.markdown("### Kayıt Özeti")
    col_a,col_b,col_c,col_d=st.columns(4)
    col_a.metric("Toplam Kayıt (filtreli)",len(df_filtered))
    col_b.metric("Toplam Kayıt (tüm)",len(df))
    col_c.metric("Farklı Kullanıcı Sayısı",df_filtered["Kullanici_Adi"].nunique())
    col_d.metric("İzlenen Olay Türü Sayısı",df_filtered["Olay_Turu"].nunique())

    # ---------- Olay Türüne Göre Grafikler ----------
    st.markdown("---")
    st.markdown("### Olay Türlerine Göre Günlük Aktivite")
    for olay_turu in df_filtered["Olay_Turu"].unique():
        subset=df_filtered[df_filtered["Olay_Turu"]==olay_turu]
        if not subset.empty:
            df_time=subset.copy()
            df_time["Tarih_Gun"]=df_time["Tarih"].dt.floor("D")
            time_count=df_time.groupby("Tarih_Gun").size().reset_index(name="count")
            fig=px.line(time_count,x="Tarih_Gun",y="count",markers=True,
                        title=f"{olay_turu} Olayları - Günlük Sayılar",color_discrete_sequence=PASTEL_COLORS)
            fig.update_layout(plot_bgcolor="rgba(0,0,0,0)",paper_bgcolor="rgba(0,0,0,0)")
            st.plotly_chart(fig,width='stretch')
            st.markdown(f"**Açıklama:** Bu grafik {olay_turu} türündeki olayların günlük sayısını gösterir. Ani artışlar anomali olabilir ve dikkatle incelenmelidir.")

    # ---------- Anomali Tespiti ----------
    st.markdown("---")
    st.markdown("### Anomali Tespiti (Günlük Olay Sayısı) - Yorumlu")
    anomaly_report=[]
    for olay_turu in df_filtered["Olay_Turu"].unique():
        subset=df_filtered[df_filtered["Olay_Turu"]==olay_turu]
        daily_counts=subset.groupby(subset["Tarih"].dt.date).size()
        mean=daily_counts.mean()
        std=daily_counts.std()
        threshold=mean+2*std
        for tarih,count in daily_counts.items():
            anomaly=count>threshold
            yorum="Normal"
            if anomaly:
                if count>threshold:
                    yorum=f"Anormal yüksek {olay_turu} aktivitesi tespit edildi (günlük ort: {mean:.1f}, σ: {std:.1f})"
            anomaly_report.append({"Tarih":tarih,"Olay_Turu":olay_turu,"Count":count,"Anomali":anomaly,"Yorum":yorum})
    df_anomaly=pd.DataFrame(anomaly_report)
    st.dataframe(df_anomaly,width='stretch')
    st.markdown("**Açıklama:** 'Anomali' sütunu True ise, o gün olağan dışı aktivite vardır. Yorum sütunu, durumu anlaşılır şekilde açıklar.")

    # ---------- En Aktif Kaynaklar ----------
    st.markdown("---")
    st.markdown("### En Aktif Kaynaklar / Programlar (Top 10)")
    top_src=df_filtered.groupby("Kaynak").size().reset_index(name="count").sort_values("count",ascending=False).head(10)
    fig2=px.bar(top_src,x="count",y="Kaynak",orientation="h",title="En Aktif Kaynaklar",color="count",color_continuous_scale=["#f7c6d9","#d6b3ff"])
    st.plotly_chart(fig2,width='stretch')

    # ---------- Son Kayıtlar ----------
    st.markdown("---")
    st.markdown("### Son Kayıtlar (Detaylı)")
    st.dataframe(df_filtered.sort_values("Tarih",ascending=False).reset_index(drop=True).head(200),width='stretch')
