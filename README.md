# AI-Based Real-Time Cyber Threat Detection System Using Machine Learning

Final Year Project (FYP) — BS Computer Science
Government College University Faisalabad (GCUF)

**Students:** Ali Hamad & Hafiz Muhammad Abdullah

> **Pehli baar project chala rahe hain?** Pehle [`SETUP_GUIDE_WINDOWS.md`](SETUP_GUIDE_WINDOWS.md) parhein. Us mein har step asaan alfaaz mein samjhaya gaya hai.

---

## 1. Project Overview (Project kya hai?)

This system monitors network traffic and uses a machine learning model (Random Forest) to decide whether the traffic looks **normal** or **suspicious / malicious**. When a threat is detected, the system creates an **alert**, saves it in a database, and shows it on a web **dashboard** in real time.

Simple flow:

```text
Network traffic (demo ya live)
        |
        v
Feature extraction (traffic ko numbers mein badalna)
        |
        v
Random Forest model (Normal ya Threat?)
        |
        v
Alert + SQLite database mein save
        |
        v
React dashboard par live show
```

**Scope note:** This project detects **network threats only**. It does not scan files for malware and does not check phishing URLs.

## 2. Features (System kya kya karta hai?)

- **Login system** — dashboard sirf authorized user ke liye hai.
- **Demo monitoring mode** — simulated (nakli, practice ke liye banaya gaya) network traffic generate karke poora system test kar sakte hain, bina asal network ko chhue.
- **Live monitoring mode (optional)** — Scapy ki madad se asal network packets capture karta hai. Sirf apne ya authorized network par, admin permission ke saath.
- **Machine learning classification** — har traffic flow ko Random Forest model se check karke Normal / Suspicious / Malicious jaisi class aur confidence deta hai.
- **Alerts with severity** — threat milne par alert banta hai, severity (Low / Medium / High) ke saath.
- **Dashboard** — monitoring status, traffic statistics, recent alerts aur detection history ek hi screen par.
- **History / logs** — purani detections SQLite database mein save rehti hain, baad mein dekh sakte hain.
- **REST API** — React frontend aur Flask backend JSON ke zariye baat karte hain.

## 3. Tech Stack (Konsi technologies use hui hain?)

| Part | Technology | Kaam |
|---|---|---|
| Frontend | React (Vite) | Dashboard jo browser mein khulta hai — port **5173** |
| Backend | Python + Flask | REST API server — port **5000** |
| Machine Learning | scikit-learn (Random Forest) | Traffic ko Normal / Threat classify karna |
| Data processing | Pandas, NumPy | Features tayyar karna |
| Packet capture | Scapy (optional) | Live mode mein network packets pakarna |
| Database | SQLite | Alerts, logs aur history save karna |

## 4. Folder Structure (Folders mein kya hai?)

```text
cyber-threat-detection/
|
|-- README.md                  <- Ye file (project ka introduction)
|-- SETUP_GUIDE_WINDOWS.md     <- Step-by-step setup guide (pehle ye parhein)
|-- start_backend.bat          <- Double-click se backend start karne ke liye
|-- start_frontend.bat         <- Double-click se frontend start karne ke liye
|-- .gitignore
|
|-- backend/                   <- Flask server (Python)
|   |-- app.py                 <- Backend start karne wali main file
|   |-- requirements.txt       <- Python libraries ki list
|   |-- generate_demo_model.py <- Sirf fallback: synthetic demo model (trained model ko overwrite kar deta hai — aam tor par na chalayein)
|   |-- train_model.py         <- Asal CICIDS2017 dataset par model train karta hai
|   |-- model/                 <- Trained CICIDS2017 model yahan hai (model.pkl + model_metadata.json)
|   `-- ...                    <- Baqi backend modules (detection, database, alerts)
|
`-- frontend/                  <- React dashboard (JavaScript)
    |-- package.json           <- Frontend libraries ki list
    |-- index.html
    `-- src/                   <- Dashboard ka code (pages, components)
```

> Note: kuch files pehli baar chalane par khud ban jati hain, masalan `.venv` folder (Python ka virtual environment), `node_modules` folder (frontend libraries), database file (`.db`) aur model file (`.pkl`). Ye normal hai.

## 5. Quick Start (Jaldi shuru karna hai to)

Poori tafseel [`SETUP_GUIDE_WINDOWS.md`](SETUP_GUIDE_WINDOWS.md) mein hai. Short version:

**Terminal 1 — Backend:**

```powershell
cd backend
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
py app.py
```

**Terminal 2 — Frontend (naya terminal kholein):**

```powershell
cd frontend
npm install
npm run dev
```

Phir browser mein kholein: **http://localhost:5173**

**Demo login:**

| Username | Password |
|---|---|
| `admin` | `admin123` |

Login ke baad dashboard se **Demo Monitoring** start karein. Kuch dair mein alerts aur statistics nazar aana shuru ho jayenge.

> **⚠️ Bohat important:** Trained CICIDS2017 model pehle se `backend/model/model.pkl` mein mojood hai. **`py generate_demo_model.py` dobara NA chalayein** — ye synthetic demo model bana kar asal trained model ko overwrite kar dega. Wo script sirf us surat mein hai jab trained model file mojood na ho.

> **Yaad rakhein:** Backend aur frontend **dono** chal rahe honay chahiyein. Agar sirf frontend chal raha ho to dashboard "backend offline" jaisa error dikhayega.

## 6. Demo Mode vs Live Mode (Farq samjhein)

| Cheez | Demo Mode | Live Mode |
|---|---|---|
| Traffic kahan se aata hai? | System khud simulated traffic banata hai | Asal network se Scapy packets capture karta hai |
| Internet / network chahiye? | Nahi | Haan, authorized network chahiye |
| Admin permission chahiye? | Nahi | Haan (Windows par Administrator, aur aksar Npcap bhi) |
| Kab use karein? | Roz ki practice, presentation, viva demo | Sirf jab asal network par test karna ho aur permission ho |
| Risk | Koi nahi | Galat network par chalana ghair-qanooni ho sakta hai |

**Rule:** Live mode sirf apne computer / apne network ya university lab ke authorized network par chalayein. Kisi aur ke network ko baghair ijazat monitor karna theek nahi hai.

## 7. Dataset aur Model — Asal Results

- Model **CICIDS2017 (MachineLearningCSV)** dataset par trained hai — Canadian Institute for Cybersecurity, University of New Brunswick ka mashhoor network intrusion detection dataset (8 CSV files, **2,830,743 labelled flows**: BENIGN + 14 attack types).
- CICIDS2017 columns ko project ke **15 live flow features** par map kiya gaya hai (tafseel `backend/train_model.py` ke docstring mein hai), taake trained model dashboard mein demo/live traffic par bhi chal sake.
- Training ke liye **stratified random sample of 600,000 flows** liya gaya (481,395 BENIGN / 118,605 attack), phir **450,000 train / 150,000 held-out test** split (stratified, random_state = 42).
- **Random Forest**: 200 trees, min_samples_leaf = 2, class_weight = balanced_subsample. Labels binary hain: BENIGN = 0, har attack type = 1.
- **Held-out test results (150,000 flows): Accuracy 99.60% · Precision 98.78% · Recall 99.21% · F1-score 99.00%** · Confusion matrix: TN = 119,987 · FP = 362 · FN = 235 · TP = 29,416.
- Tafseel aur retraining ke steps `MODEL_RESULTS.md` mein hain. Trained model (`backend/model/model.pkl`) package mein shamil hai, retraining optional hai.
- `generate_demo_model.py` sirf fallback hai (synthetic data) agar trained model file na ho — **usey chalane se asal trained model overwrite ho jata hai, is liye aam tor par na chalayein.**

## 8. Viva Explanation Points (Viva mein kya kehna hai?)

Agar examiner pooche to ye points yaad rakhein:

1. **Problem:** Network par itna zyada traffic hota hai ke insan manually har packet check nahi kar sakta. Purane signature-based systems sirf pehchane hue attacks pakarte hain.
2. **Solution:** Machine learning model traffic ke patterns seekh kar naye aur purane, dono tarah ke suspicious behaviour ko flag kar sakta hai.
3. **Flow:** Traffic capture (demo simulation ya Scapy) → feature extraction → preprocessing (wahi steps jo training mein use hue) → Random Forest prediction → severity ke saath alert → SQLite mein save → React dashboard par live display.
4. **Random Forest kyun?** Ye tabular (numbers wale) data par achha kaam karta hai, tez hai, overfitting ka risk kam hota hai, aur feature importance bhi bata sakta hai ke konsi cheez sab se zyada matter karti hai.
5. **React + Flask kyun alag alag?** Frontend sirf dikhata hai, backend asal kaam (detection, database, API) karta hai. Dono REST API / JSON se baat karte hain, is liye dono ko alag alag test aur change kar sakte hain.
6. **SQLite kyun?** Chhote prototype ke liye halka hai, alag database server install nahi karna parta, aur alerts/history ke liye kaafi hai.
7. **Demo vs Live:** Demo mode simulated traffic se poora system safely demonstrate karta hai. Live mode Scapy se asal packets leta hai lekin admin permission aur authorized network lazmi hai.
8. **Sab se mushkil hissa:** Live packets se wahi features banana jo training dataset (CICIDS2017) mein thay — isay *feature compatibility* kehte hain. Agar features match na karein to model ghalat prediction dega.
9. **Limitations:** System sirf alert deta hai, traffic ko khud block nahi karta (IDS hai, IPS nahi). Encrypted traffic ke andar ka content nahi dekh sakta. Model binary hai (BENIGN vs attack) — attack ki exact type nahi batata. CICIDS2017 ke kuch columns (protocol, source port) CSV mein nahi thay, is liye mapping mein un ki default values use hui hain.
10. **Future work:** Attack-type (multi-class) classification, email/SMS alerts, traffic blocking (IPS), zyada models ka comparison (XGBoost, Neural Network), CICFlowMeter ke full features, aur cloud deployment.

## 9. Troubleshooting (Masla ho to pehle ye dekhein)

| Masla | Hal (short) |
|---|---|
| `py` ya `python` recognized nahi | Python install karein aur "Add to PATH" tick karein — setup guide dekhein |
| `.venv\Scripts\activate` par error | Execution policy ka masla hai; guide mein alternative tareeqa diya hai |
| Dashboard khulta hai lekin data nahi aata | Backend chal raha hai ya nahi check karein (`py app.py` wala terminal) |
| `npm` recognized nahi | Node.js (LTS) install karein, phir VS Code dobara kholein |
| Port already in use | Purana server band karein (Ctrl+C) ya computer restart karke dobara try karein |
| Live mode kaam nahi karta | Admin permission + Npcap chahiye; pehle demo mode se test karein |

Poori table aur har error ki tafseel [`SETUP_GUIDE_WINDOWS.md`](SETUP_GUIDE_WINDOWS.md) ke aakhir mein hai.

## 10. Future Work (Aage kya ho sakta hai?)

- Attack ki type pehchanna (multi-class classification: DoS, PortScan, DDoS waghera alag alag).
- Doosre models (Logistic Regression, XGBoost, Neural Network) se comparison.
- Live feature extraction ko CICFlowMeter ke full feature set ke mutabiq banana.
- Email / SMS par alert bhejna.
- Sirf detection se aage barh kar prevention (suspicious IP block karna).
- User roles (Admin / Analyst) aur behtar security (password hashing, HTTPS).
- Cloud par deployment taake dashboard kahin se bhi khul sake.

---

*Ye project taleemi maqsad ke liye hai. Live monitoring sirf authorized network par karein.*
