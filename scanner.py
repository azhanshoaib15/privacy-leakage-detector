import os
import pandas as pd
from androguard.misc import AnalyzeAPK

# ─── Risk Score Mapping ───────────────────────────────────────────────────────
PERMISSION_RISK = {
    # High Risk
    "android.permission.CAMERA":                   ("High", 10),
    "android.permission.RECORD_AUDIO":             ("High", 10),
    "android.permission.ACCESS_FINE_LOCATION":     ("High", 10),
    "android.permission.ACCESS_COARSE_LOCATION":   ("High", 8),
    "android.permission.READ_SMS":                 ("High", 10),
    "android.permission.SEND_SMS":                 ("High", 9),
    "android.permission.READ_CALL_LOG":            ("High", 10),
    "android.permission.WRITE_CALL_LOG":           ("High", 9),
    "android.permission.READ_CONTACTS":            ("High", 8),
    "android.permission.PROCESS_OUTGOING_CALLS":   ("High", 9),

    # Medium Risk
    "android.permission.READ_EXTERNAL_STORAGE":    ("Medium", 5),
    "android.permission.WRITE_EXTERNAL_STORAGE":   ("Medium", 5),
    "android.permission.GET_TASKS":                ("Medium", 4),
    "android.permission.READ_PHONE_STATE":         ("Medium", 5),
    "android.permission.GET_ACCOUNTS":             ("Medium", 4),

    # Low Risk
    "android.permission.INTERNET":                 ("Low", 1),
    "android.permission.ACCESS_NETWORK_STATE":     ("Low", 1),
    "android.permission.ACCESS_WIFI_STATE":        ("Low", 1),
    "android.permission.VIBRATE":                  ("Low", 1),
    "android.permission.RECEIVE_BOOT_COMPLETED":   ("Low", 2),
    "android.permission.WAKE_LOCK":                ("Low", 1),
}

RISK_THRESHOLD = {
    "High":   15,   # total score >= 15 → High Risk app
    "Medium": 5,    # total score >= 5  → Medium Risk app
}

def get_risk_label(total_score):
    """Convert a numeric score to a risk label."""
    if total_score >= RISK_THRESHOLD["High"]:
        return "High Risk"
    elif total_score >= RISK_THRESHOLD["Medium"]:
        return "Medium Risk"
    else:
        return "Low Risk"

def analyze_apk(apk_path):
    """
    Analyze a single APK file.
    Returns a dict with filename, permissions found, total score, and risk label.
    """
    print(f"  Scanning: {os.path.basename(apk_path)} ...")
    try:
        a, d, dx = AnalyzeAPK(apk_path)
        permissions = list(a.get_permissions())
    except Exception as e:
        print(f"  ERROR reading {apk_path}: {e}")
        return None

    total_score   = 0
    high_perms    = []
    medium_perms  = []
    low_perms     = []
    unknown_perms = []

    for perm in permissions:
        if perm in PERMISSION_RISK:
            level, score = PERMISSION_RISK[perm]
            total_score += score
            if level == "High":
                high_perms.append(perm)
            elif level == "Medium":
                medium_perms.append(perm)
            else:
                low_perms.append(perm)
        else:
            unknown_perms.append(perm)

    risk_label = get_risk_label(total_score)

    return {
        "APK File":             os.path.basename(apk_path),
        "Total Permissions":    len(permissions),
        "High Risk Permissions":   ", ".join(high_perms)   or "None",
        "Medium Risk Permissions": ", ".join(medium_perms) or "None",
        "Low Risk Permissions":    ", ".join(low_perms)    or "None",
        "Unknown Permissions":     ", ".join(unknown_perms) or "None",
        "Risk Score":           total_score,
        "Risk Label":           risk_label,
    }

def scan_folder(folder_path):
    """
    Scan all APK files in the given folder.
    Returns a list of result dicts.
    """
    apk_files = [
        os.path.join(folder_path, f)
        for f in os.listdir(folder_path)
        if f.lower().endswith(".apk")
    ]

    if not apk_files:
        print(f"No APK files found in: {folder_path}")
        return []

    print(f"\nFound {len(apk_files)} APK file(s) in '{folder_path}'")
    print("-" * 50)

    results = []
    for apk_path in apk_files:
        result = analyze_apk(apk_path)
        if result:
            results.append(result)
            print(f"  → Risk Label: {result['Risk Label']} | Score: {result['Risk Score']}")

    return results

def save_report(results, output_file="privacy_report.xlsx"):
    """Save results to an Excel report."""
    if not results:
        print("No results to save.")
        return

    df = pd.DataFrame(results)

    # Sort by Risk Score descending (highest risk first)
    df = df.sort_values("Risk Score", ascending=False).reset_index(drop=True)

    df.to_excel(output_file, index=False)
    print(f"\nReport saved to: {output_file}")

    # Print summary to console
    print("\n" + "=" * 50)
    print("           PRIVACY LEAKAGE REPORT SUMMARY")
    print("=" * 50)
    print(f"  Total APKs scanned : {len(results)}")
    print(f"  High Risk apps     : {df[df['Risk Label'] == 'High Risk'].shape[0]}")
    print(f"  Medium Risk apps   : {df[df['Risk Label'] == 'Medium Risk'].shape[0]}")
    print(f"  Low Risk apps      : {df[df['Risk Label'] == 'Low Risk'].shape[0]}")
    print("=" * 50)
    print("\nTop Risky Apps:")
    for _, row in df.head(5).iterrows():
        print(f"  {row['APK File']:40s} | {row['Risk Label']:12s} | Score: {row['Risk Score']}")

if __name__ == "__main__":
    print("=" * 50)
    print("     PRIVACY LEAKAGE DETECTOR")
    print("     By: Azhan Shoaib & Muhammad Subhan Tariq")
    print("=" * 50)

    # Get folder path from user
    folder = input("\nEnter the path to the folder containing APK files: ").strip()

    if not os.path.isdir(folder):
        print(f"ERROR: '{folder}' is not a valid directory.")
    else:
        results = scan_folder(folder)
        if results:
            save_report(results, output_file="privacy_report.xlsx")
            print("\nDone! Open 'privacy_report.xlsx' to view the full report.")