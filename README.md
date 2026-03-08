# 🔐 Privacy Leakage Detector

A static analysis tool that scans Android APK files to detect risky permissions and identify privacy-violating apps.

> **Authors:** Azhan Shoaib (22P-9054) · Muhammad Subhan Tariq (22P-9067)  
> **Course:** Cybersecurity / Android Security

---

## 📌 Features

- 🔍 **Automatic APK Scanning** — scans all APKs in a folder at once
- 🏷️ **Permission Extraction** — uses Androguard to extract all declared permissions
- ⚠️ **Risk Scoring** — assigns scores based on permission sensitivity
- 📊 **Risk Labels** — classifies each app as Low, Medium, or High Risk
- 📁 **Excel Report** — outputs a detailed `privacy_report.xlsx`

---

## 🔴 Risk Categories

| Risk Level | Example Permissions |
|---|---|
| **High Risk** | Camera, Microphone, Location, SMS, Call Logs, Contacts |
| **Medium Risk** | Storage Access, Phone State, Task Access |
| **Low Risk** | Internet, Network State, Vibration |

---

## 🗂️ Project Structure

```
privacy-leakage-detector/
├── scanner.py          ← main script
├── apks/               ← put your APK files here
├── requirements.txt
├── .gitignore
└── README.md
```

---

## ⚙️ Installation

**1. Clone the repository**
```bash
git clone https://github.com/YOUR_USERNAME/privacy-leakage-detector.git
cd privacy-leakage-detector
```

**2. Install dependencies**
```bash
pip install -r requirements.txt
```

---

## ▶️ How to Run

```bash
python scanner.py
```

You will be prompted to enter the folder path containing your APK files:
```
Enter the path to the folder containing APK files: ./apks
```

---

## 💡 Example Output

```
Found 3 APK file(s) in './apks'
--------------------------------------------------
  Scanning: com.example.app1.apk ...
  → Risk Label: High Risk   | Score: 38
  Scanning: com.example.app2.apk ...
  → Risk Label: Medium Risk | Score: 9
  Scanning: com.example.app3.apk ...
  → Risk Label: Low Risk    | Score: 2

==================================================
           PRIVACY LEAKAGE REPORT SUMMARY
==================================================
  Total APKs scanned : 3
  High Risk apps     : 1
  Medium Risk apps   : 1
  Low Risk apps      : 1
==================================================
Report saved to: privacy_report.xlsx
```

---

## 🛠️ Tech Stack

| Library | Purpose |
|---|---|
| `androguard` | APK parsing and permission extraction |
| `pandas` | Data handling and Excel export |
| `openpyxl` | Writing `.xlsx` report files |

---

## 🔮 Future Improvements

- Web-based UI using Flask
- Dynamic risk scoring using ML
- Detection of permission misuse patterns
- Support for bulk download and scan from app stores

---

## 📄 License

This project is for educational purposes in cybersecurity research.
