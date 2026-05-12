# SSH Log Analiz Aracı — NanoPi R5S

NanoPi R5S üzerinde çalışan OpenWrt / FriendlyWrt sistemine SSH ile bağlanarak
SSH giriş loglarını otomatik çeken ve analiz eden bir Python aracıdır.

## Özellikler

- Router'a otomatik SSH bağlantısı (şifre veya key ile)
- Log dosyasını otomatik bulur (`/var/log/messages`, `/tmp/log/messages`, `logread`)
- Başarısız ve başarılı giriş denemelerini tespit eder
- Şüpheli IP adreslerini listeler (ayarlanabilir eşik değeri)
- En çok deneme yapan TOP 5 kaynağı sıralar
- Saatlik saldırı dağılımını terminal grafiği olarak gösterir
- Tüm sonuçları JSON dosyasına kaydeder

## Kullanılan Kütüphaneler

Tüm kütüphaneler Python ile birlikte gelir, ek kurulum gerekmez.

```
subprocess, re, json, os, collections, datetime, getpass
```

## Kurulum

```bash
# Repoyu klonla
git clone https://github.com/kullanici_adi/ssh-log-analiz.git
cd ssh-log-analiz

# sshpass kur (şifre ile bağlanacaksan)
sudo apt install sshpass
```

## Kullanım

```bash
python3 nanopi_ssh_analiz.py
```

Program çalışınca sırayla şunları sorar:

```
Router IP adresi  (örn: 192.168.1.1) : 192.168.2.1
SSH portu         [Enter = 22]        :
Kullanıcı adı     [Enter = root]      :
Bağlantı yöntemi:
  1) Şifre ile
  2) SSH key ile
```

## Örnek Çıktı

```
====================================================
  SONUÇLAR
====================================================

  Toplam başarısız deneme  : 742
  Farklı IP/kullanıcı      : 38
  Başarılı giriş           : 3
  Şüpheli kaynak (3+)      : 12

--- TOP 5 SALDIRGAN ---
  1. 185.220.101.5 (root)      198 deneme
  2. 103.99.0.122 (admin)       87 deneme
  3. 45.142.212.1 (test)        54 deneme

--- SAATLİK SALDIRI DAĞILIMI ---
  03:00   198   xxxxxxxxxxxxxxxxxxxxxxxxx
  04:00    45   xxxxxx
  14:00     5   x

[OK] Sonuclar 'sonuclar_nanopi.json' dosyasina kaydedildi.
```

## Desteklenen Log Formatları

| Servis | Format |
|--------|--------|
| dropbear (OpenWrt) | `Bad password attempt for 'root' from 1.2.3.4` |
| dropbear (OpenWrt) | `Login attempt for nonexistent user 'admin'` |
| sshd (klasik) | `Failed password for root from 1.2.3.4 port 22` |

## Ayarlar

`nanopi_ssh_analiz.py` dosyasının üstündeki sabitler değiştirilebilir:

```python
SUPHE_ESIGI = 3   # Kaç başarısız denemeden sonra şüpheli sayılsın
```

## Notlar

- Bu araç yalnızca eğitim amaçlıdır
- Yalnızca kendi cihazlarınızda kullanın
- Gerçek sistemlere izinsiz erişim yasal değildir

## Lisans

MIT
