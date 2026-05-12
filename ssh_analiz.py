import subprocess
import re
import json
import os
from collections import Counter
from datetime import datetime
from getpass import getpass

SONUC_DOSYASI = "sonuclar_nanopi.json"
SUPHE_ESIGI   = 3

OLASILOG_YOLLARI = [
    "/var/log/messages",
    "/tmp/log/messages",
    "/var/log/auth.log",
]


def baglanti_bilgisi_al():
    print("\n" + "="*52)
    print("   NanoPi R5S — SSH LOG ANALİZ ARACI")
    print("="*52)

    ip        = input("\nRouter IP adresi & Host Adı: ").strip()
    port      = input("SSH portu         Varsayılan = 22        : ").strip() or "22"
    kullanici = input("Kullanıcı adı     Varsayılan = root      : ").strip() or "root"

    print("\nBağlantı yöntemi:")
    print("  1) Şifre ile")
    print("  2) SSH key ile")
    yontem = input("  Seçim [1/2]: ").strip()

    sifre    = None
    key_yolu = None

    if yontem == "2":
        adaylar = [
            os.path.expanduser("~/.ssh/id_ed25519"),
            os.path.expanduser("~/.ssh/id_rsa"),
        ]
        for aday in adaylar:
            if os.path.exists(aday):
                key_yolu = aday
                print(f"  [OK] Key bulundu -> {aday}")
                break
        if not key_yolu:
            key_yolu = input("  Key bulunamadi, tam yolu girin: ").strip()
    else:
        sifre = getpass("  Sifre: ")

    return ip, port, kullanici, sifre, key_yolu


def komut_calistir(ip, port, kullanici, sifre, key_yolu, komut):
    if key_yolu:
        cmd = [
            "ssh",
            "-i", key_yolu,
            "-p", port,
            "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=8",
            "-o", "BatchMode=yes",
            f"{kullanici}@{ip}",
            komut
        ]
    else:
        if subprocess.run(["which", "sshpass"], capture_output=True).returncode != 0:
            print("\n[*] sshpass kuruluyor (sudo gerekebilir)...")
            r = subprocess.run(["sudo", "apt-get", "install", "-y", "sshpass"])
            if r.returncode != 0:
                print("  [HATA] sshpass kurulamadi. Manuel olarak kurun:")
                print("         sudo apt install sshpass")
                return None

        cmd = [
            "sshpass", "-p", sifre,
            "ssh",
            "-p", port,
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "ConnectTimeout=8",
            f"{kullanici}@{ip}",
            komut
        ]

    sonuc = subprocess.run(cmd, capture_output=True, text=True)

    if sonuc.returncode != 0:
        hata = sonuc.stderr
        if sifre:
            hata = hata.replace(sifre, "***")
        print(f"  [HATA] {hata.strip()}")
        return None

    return sonuc.stdout


def baglantiyi_test_et(ip, port, kullanici, sifre, key_yolu):
    print(f"\n[*] {ip} adresine baglaniliyor...")
    cikti = komut_calistir(ip, port, kullanici, sifre, key_yolu, "echo BAGLANDI")
    if cikti and "BAGLANDI" in cikti:
        print("  [OK] Baglanti basarili!")
        return True
    print("  [HATA] Baglanti kurulamadi. IP, port ve sifreyi kontrol edin.")
    return False


def log_bul(ip, port, kullanici, sifre, key_yolu):
    print("\n[*] Log dosyasi aranıyor...")

    for yol in OLASILOG_YOLLARI:
        cikti = komut_calistir(
            ip, port, kullanici, sifre, key_yolu,
            f"test -f {yol} && grep -c 'dropbear\\|sshd' {yol} 2>/dev/null || echo 0"
        )
        if cikti and cikti.strip().isdigit() and int(cikti.strip()) > 0:
            print(f"  [OK] Bulundu: {yol}  ({cikti.strip()} SSH satiri)")
            return ("dosya", yol)

    print("  [*] Dosya bulunamadi, 'logread' deneniyor...")
    cikti = komut_calistir(
        ip, port, kullanici, sifre, key_yolu,
        "logread 2>/dev/null | grep -c 'dropbear\\|sshd' || echo 0"
    )
    if cikti and cikti.strip().isdigit() and int(cikti.strip()) > 0:
        print(f"  [OK] logread calisiyor  ({cikti.strip()} SSH satiri)")
        return ("logread", None)

    print("  [HATA] Hicbir log kaynagi bulunamadi.")
    return (None, None)


def loglari_cek(ip, port, kullanici, sifre, key_yolu, kaynak_tip, kaynak_yol):
    print("\n[*] Loglar cekiliyor...")

    if kaynak_tip == "logread":
        komut = "logread | grep -E 'dropbear|sshd'"
    else:
        komut = f"grep -E 'dropbear|sshd' {kaynak_yol}"

    cikti = komut_calistir(ip, port, kullanici, sifre, key_yolu, komut)

    if not cikti:
        return []

    satirlar = cikti.splitlines()
    print(f"  [OK] {len(satirlar)} SSH log satiri alindi.")
    return satirlar


def analiz_et(satirlar):
    basarisiz = {}
    basarili  = []
    saatler   = []

    for satir in satirlar:
        e = re.search(
            r"(\d{2}):(\d{2}):\d{2}.*[Bb]ad password.*?['\"]?(\w+)['\"]? from ([\d.]+)",
            satir
        )
        if e:
            saat      = int(e.group(1))
            kullanici = e.group(3)
            ip        = e.group(4)
            anahtar   = f"{ip} ({kullanici})"
            basarisiz[anahtar] = basarisiz.get(anahtar, 0) + 1
            saatler.append(saat)
            continue

        e2 = re.search(
            r"(\d{2}):(\d{2}):\d{2}.*nonexistent user ['\"]?(\w+)['\"]? from ([\d.]+)",
            satir
        )
        if e2:
            saat      = int(e2.group(1))
            kullanici = e2.group(3)
            ip        = e2.group(4)
            anahtar   = f"{ip} ({kullanici})"
            basarisiz[anahtar] = basarisiz.get(anahtar, 0) + 1
            saatler.append(saat)
            continue

        e3 = re.search(
            r"(\d{2}):(\d{2}):\d{2}.*Failed password for (?:invalid user )?(\S+) from ([\d.]+)",
            satir
        )
        if e3:
            saat      = int(e3.group(1))
            kullanici = e3.group(3)
            ip        = e3.group(4)
            anahtar   = f"{ip} ({kullanici})"
            basarisiz[anahtar] = basarisiz.get(anahtar, 0) + 1
            saatler.append(saat)
            continue

        e4 = re.search(
            r"(\d{2}):(\d{2}):\d{2}.*[Pp]assword auth succeeded for ['\"]?(\w+)['\"]? from ([\d.]+)",
            satir
        )
        if e4:
            basarili.append({
                "kullanici": e4.group(3),
                "ip"       : e4.group(4),
                "saat"     : int(e4.group(1))
            })
            continue

        e5 = re.search(
            r"(\d{2}):(\d{2}):\d{2}.*Accepted password for (\S+) from ([\d.]+)",
            satir
        )
        if e5:
            basarili.append({
                "kullanici": e5.group(3),
                "ip"       : e5.group(4),
                "saat"     : int(e5.group(1))
            })

    return basarisiz, basarili, saatler


def suphelileri_bul(basarisiz):
    return {k: v for k, v in basarisiz.items() if v >= SUPHE_ESIGI}


def top5_bul(basarisiz):
    sirali = sorted(basarisiz.items(), key=lambda x: x[1], reverse=True)
    return sirali[:5]


def saat_grafigi(saatler):
    if not saatler:
        print("  Veri yok.")
        return {}

    sayac    = Counter(saatler)
    en_fazla = max(sayac.values())

    print("\n  Saat   Adet   Grafik")
    print("  " + "-"*42)
    for saat in range(24):
        adet = sayac.get(saat, 0)
        bar  = "x" * int((adet / en_fazla) * 25) if en_fazla else ""
        print(f"  {saat:02d}:00  {adet:4d}   {bar}")

    print("\n  En yogun 3 saat:")
    for saat, adet in sayac.most_common(3):
        print(f"    -> {saat:02d}:00  -  {adet} deneme")

    return dict(sayac)


def yazdir(basarisiz, basarili, supheliler, top5, saatler):
    print("\n" + "="*52)
    print("  SONUCLAR")
    print("="*52)

    print(f"\n  Toplam basarisiz deneme  : {sum(basarisiz.values())}")
    print(f"  Farkli IP/kullanici      : {len(basarisiz)}")
    print(f"  Basarili giris           : {len(basarili)}")
    print(f"  Supheliler ({SUPHE_ESIGI}+)          : {len(supheliler)}")

    print("\n--- TOP 5 SALDIRGAN ---")
    if top5:
        for i, (k, v) in enumerate(top5, 1):
            print(f"  {i}. {k:38s} {v} deneme")
    else:
        print("  Kayit bulunamadi.")

    print(f"\n--- SUPHELILER ({SUPHE_ESIGI}+ deneme) ---")
    if supheliler:
        for k, v in supheliler.items():
            print(f"  [!] {k:38s} {v} deneme")
    else:
        print("  Supheli bulunamadi.")

    print("\n--- BASARILI GIRISLER ---")
    if basarili:
        for b in basarili[:10]:
            print(f"  {b['kullanici']:15s} <- {b['ip']:20s} saat {b['saat']:02d}:xx")
        if len(basarili) > 10:
            print(f"  ... ve {len(basarili)-10} giris daha")
    else:
        print("  Basarili giris kaydi yok.")

    print("\n--- SAATLIK SALDIRI DAGILIMI ---")
    saat_sayac = saat_grafigi(saatler)
    return saat_sayac


def json_kaydet(basarisiz, basarili, supheliler, top5, saat_sayac):
    veri = {
        "analiz_tarihi"    : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "cihaz"            : "NanoPi R5S (OpenWrt/FriendlyWrt)",
        "ozet": {
            "toplam_basarisiz" : sum(basarisiz.values()),
            "toplam_basarili"  : len(basarili),
            "supheliler_sayisi": len(supheliler)
        },
        "top5"             : [{"kaynak": k, "deneme": v} for k, v in top5],
        "supheliler"       : supheliler,
        "basarili_girisler": basarili,
        "saatlik_dagilim"  : {f"{int(k):02d}:00": v for k, v in saat_sayac.items()}
    }

    with open(SONUC_DOSYASI, "w", encoding="utf-8") as f:
        json.dump(veri, f, indent=4, ensure_ascii=False)

    print(f"\n[OK] Sonuclar '{SONUC_DOSYASI}' dosyasina kaydedildi.")


if __name__ == "__main__":
    ip, port, kullanici, sifre, key_yolu = baglanti_bilgisi_al()

    if not baglantiyi_test_et(ip, port, kullanici, sifre, key_yolu):
        exit()

    kaynak_tip, kaynak_yol = log_bul(ip, port, kullanici, sifre, key_yolu)
    if not kaynak_tip:
        exit()

    satirlar = loglari_cek(ip, port, kullanici, sifre, key_yolu, kaynak_tip, kaynak_yol)
    if not satirlar:
        print("\n[!] Log satiri alinamadi.")
        exit()

    basarisiz, basarili, saatler = analiz_et(satirlar)

    if not basarisiz and not basarili:
        print("\n[!] Taninan SSH giris satiri bulunamadi.")
        print("    Router'in dropbear veya sshd loglari farkli formatta olabilir.")
        exit()

    supheliler = suphelileri_bul(basarisiz)
    top5       = top5_bul(basarisiz)
    saat_sayac = yazdir(basarisiz, basarili, supheliler, top5, saatler)
    json_kaydet(basarisiz, basarili, supheliler, top5, saat_sayac)