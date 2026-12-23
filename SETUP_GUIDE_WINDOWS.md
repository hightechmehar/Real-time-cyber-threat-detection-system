# Setup Guide — Windows par Project Chalana (Step by Step)

Ye guide un ke liye hai jo pehli baar ye project chala rahe hain. Har step ahista ahista, ek ek karke karein. Jaldi na karein — zyada tar maslay ek step miss karne se hote hain.

**Project:** AI-Based Real-Time Cyber Threat Detection System Using Machine Learning
**Chahiye:** Windows computer, VS Code, internet (sirf pehli baar libraries download karne ke liye)

> **Sab se important baat:** Is project ke **do hisse** hain — **Backend** (Flask, Python) aur **Frontend** (React dashboard). Dono ko **alag alag terminal** mein ek saath chalana hai. Agar sirf ek chalaya to project kaam nahi karega.

---

## Hissa 1: Pehle Ye Software Install Karein (Prerequisites)

Teen cheezein chahiyein:

| Software | Version | Kahan se download karein |
|---|---|---|
| Python | 3.11 ya us se naya | https://www.python.org/downloads/ |
| Node.js | LTS version | https://nodejs.org/ (LTS wala button) |
| VS Code | Latest | https://code.visualstudio.com/ |

### Python install karte waqt khaas khayal

Python ke installer ki **pehli screen** par neeche ek checkbox hota hai:

```text
[ ] Add python.exe to PATH
```

**Is par tick lazmi karein**, phir "Install Now" dabayein. Agar ye tick miss ho gaya to baad mein `py` command kaam nahi karegi.

### Check karein ke sab install ho gaya hai

VS Code kholein, phir upar menu se **Terminal → New Terminal** kholein. Neeche ek kala box (terminal) khul jayega. Us mein ye teen commands ek ek karke likhein aur har ek ke baad **Enter** dabayein:

```powershell
py --version
node --version
npm --version
```

Har command par version number aana chahiye, masalan:

```text
Python 3.11.x        (ya 3.12.x)
v20.x.x              (Node ka version)
10.x.x               (npm ka version)
```

- Agar teeno par version aaya → sab theek hai, Hissa 2 par jayein.
- Agar kisi par **"is not recognized"** wala error aaya → wo software ya to install nahi hua, ya install ke baad VS Code dobara nahi khola. Pehle VS Code band karke dobara kholein, phir bhi error aaye to wo software dobara install karein (Python ke liye "Add to PATH" wala tick yaad rakhein).

> **Terminal kahan hai?** VS Code mein upar wale menu mein **Terminal** likha hota hai. Us par click karke **New Terminal** select karein. Shortcut: **Ctrl + `** (backtick wali key, Esc ke neeche hoti hai).

---

## Hissa 2: Project Folder VS Code Mein Kholein

1. VS Code kholein.
2. **File → Open Folder** par click karein.
3. Project ka main folder select karein — wahi folder jis ke andar `backend` aur `frontend` dono folder hain.
4. Left side par aap ko `backend`, `frontend`, `README.md` waghera nazar aane chahiyein.

> **Galti jo aksar hoti hai:** Sirf `backend` folder ya sirf ek file khol lena. Hamesha **poora project folder** kholein.

---

## Hissa 3: Backend Chalayein (Terminal 1)

Terminal kholein (**Terminal → New Terminal**). Ab neeche wale steps **ek ek karke** karein. Har command likh kar **Enter** dabayein aur us ke mukammal honay ka intzar karein.

### Step 1: Backend folder mein jayein

```powershell
cd backend
```

Ab terminal ki line ke aakhir mein `backend` likha nazar aana chahiye. Is ka matlab hai aap sahi folder mein hain.

### Step 2: Virtual environment banayein

```powershell
py -m venv .venv
```

- Ye command `backend` ke andar `.venv` naam ka ek naya folder banati hai. Is folder mein is project ki Python libraries alag se rehti hain taake doosre projects se mix na hon.
- Is mein **thodi dair (30 second tak)** lag sakti hai. Screen par kuch nazar nahi aayega — ye normal hai.
- Jab dobara command likhne wali line (prompt) aa jaye, samjhein step mukammal ho gaya.
- **Ye step sirf pehli baar karna hai.** Dobara project chalate waqt ye command phir se chalane ki zaroorat nahi.

### Step 3: Virtual environment activate karein

```powershell
.venv\Scripts\activate
```

Agar sab theek ho to line ke shuru mein `(.venv)` likha aa jayega, masalan:

```text
(.venv) PS C:\...\backend>
```

Is ka matlab hai ab jo bhi Python library install hogi, wo is project ke `.venv` folder mein jayegi.

> **Agar is step par laal rang ka error aaye** jis mein "running scripts is disabled" ya "execution policy" likha ho, to ghabrayein nahi — is ka hal neeche **Common Errors** wale hisse mein diya hai. Aap activate kiye baghair bhi aage barh sakte hain (wahan alternative tareeqa likha hai).

### Step 4: Python libraries install karein

```powershell
pip install -r requirements.txt
```

- Ye Flask, scikit-learn, Pandas waghera download karke install karega.
- **Pehli baar is mein kuch minute lag sakte hain** aur screen par bohat si lines aayengi. Ye normal hai, intzar karein.
- Aakhir mein "Successfully installed ..." jaisi line aani chahiye.
- Ye step bhi **sirf pehli baar** (ya jab `requirements.txt` change ho) karna hai.

### Step 5: Model check karein (koi command nahi chalani)

- Asal CICIDS2017 trained model pehle se `backend/model/model.pkl` mein mojood hai.
- **⚠️ `py generate_demo_model.py` NA chalayein** — ye synthetic demo model bana kar asal trained model ko overwrite kar dega. Ye script sirf us surat mein hai jab trained model file mojood hi na ho.

### Step 6: Backend server start karein

```powershell
py app.py
```

Sab theek ho to kuch is tarah ki lines aayengi:

```text
 * Running on http://127.0.0.1:5000
```

- Is ka matlab hai backend chal raha hai. **Is terminal ko band na karein** aur is mein aur kuch na likhein — server yahin chal raha hai.
- Check karna ho to browser mein **http://localhost:5000** khol kar dekhein. Kuch na kuch response aana chahiye (error page bhi aaye to matlab server chal raha hai; "site can't be reached" aaye to matlab server band hai).

> **Backend band karna ho to:** Isi terminal mein **Ctrl + C** dabayein.

---

## Hissa 4: Frontend Chalayein (Terminal 2 — Naya Terminal)

Backend wala terminal chalta rehne dein. Ab ek **doosra, naya terminal** kholein:

- VS Code mein **Terminal → New Terminal** dobara select karein, **ya**
- Terminal panel ke upar **+** wale button par click karein.

Ab naye terminal mein ye steps karein:

### Step 1: Frontend folder mein jayein

```powershell
cd frontend
```

> Agar terminal pehle se `backend` folder mein khula hai to pehle `cd ..` likh kar bahir aayein, phir `cd frontend` karein.

### Step 2: Frontend libraries install karein

```powershell
npm install
```

- Ye React aur baqi libraries download karega. `node_modules` naam ka folder ban jayega.
- **Pehli baar kuch minute lag sakte hain.** Kuch warnings (peeli lines) aayein to fikar na karein, wo aam baat hai.
- Ye step bhi **sirf pehli baar** karna hai.

### Step 3: Frontend start karein

```powershell
npm run dev
```

Sab theek ho to is tarah ki line aayegi:

```text
  Local:   http://localhost:5173/
```

- **Is terminal ko bhi band na karein.** Frontend yahin chal raha hai.
- Band karna ho to **Ctrl + C** dabayein.

---

## Hissa 5: Dashboard Kholein aur Login Karein

1. Browser (Chrome / Edge) kholein.
2. Address bar mein likhein: **http://localhost:5173**
3. Login page aayega. Ye details likhein:

| Username | Password |
|---|---|
| `admin` | `admin123` |

4. Login ke baad dashboard khul jayega.

### Demo monitoring start karna

1. Dashboard par **Demo Monitoring** (ya Start Monitoring) wala button dabayein.
2. Kuch seconds mein traffic statistics badalna shuru ho jayengi aur alerts aana shuru ho jayenge.
3. Alerts wale hisse mein har alert ki severity, waqt aur details dekh sakte hain.
4. History wale hisse mein purani detections nazar aayengi.
5. Band karna ho to **Stop Monitoring** dabayein.

> Agar dashboard khul jaye lekin data na aaye ya "backend offline" likha aaye, to matlab backend band hai. Terminal 1 mein ja kar check karein ke `py app.py` chal raha hai ya nahi.

---

## Hissa 6: Project Band Karna (Stop Karna)

1. Frontend wale terminal mein **Ctrl + C** dabayein.
2. Backend wale terminal mein **Ctrl + C** dabayein.
3. Browser tab band kar dein.

Bas, project band ho gaya.

### Dobara chalana ho to (Doosri baar se)

Pehli baar ke baad setup dobara nahi karna. Sirf ye karein:

**Terminal 1:**

```powershell
cd backend
.venv\Scripts\activate
py app.py
```

**Terminal 2:**

```powershell
cd frontend
npm run dev
```

Phir browser mein **http://localhost:5173** khol lein.

> Shortcut: Project folder mein `start_backend.bat` aur `start_frontend.bat` files bhi hain. Un par double-click karne se bhi server start ho jata hai (lekin pehli baar setup upar wale tareeqe se hi karein taake libraries install ho jayein).

---

## Hissa 7: Common Errors aur Un ka Hal (Maslay aur Hal)

| Error / Masla | Wajah | Hal |
|---|---|---|
| `'py' is not recognized...` | Python install nahi, ya "Add to PATH" tick nahi kiya tha | Python dobara install karein aur pehli screen par **Add python.exe to PATH** par tick karein. Phir VS Code band karke dobara kholein. |
| `'python' is not recognized...` | Upar wali hi wajah | `python` ki jagah `py` likhein. Windows par `py` zyada reliable hai. |
| `.venv\Scripts\activate` par "running scripts is disabled" / execution policy error | Windows PowerShell scripts chalane se rokta hai | **Hal 1:** Ye command chalayein, phir activate dobara try karein: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (pooche to `Y` likh kar Enter karein). **Hal 2 (activate kiye baghair):** Har command se pehle `.venv\Scripts\` laga dein, masalan `.venv\Scripts\python.exe -m pip install -r requirements.txt` `.venv\Scripts\python.exe app.py`. |
| `'npm' is not recognized...` | Node.js install nahi hua | https://nodejs.org se **LTS** version install karein, phir VS Code band karke dobara kholein aur `npm --version` se check karein. |
| `Address already in use` / Port 5000 ya 5173 busy hai | Server pehle se chal raha hai (shayad doosre terminal mein) | Pehle wale terminal mein ja kar **Ctrl + C** se band karein, phir dobara start karein. Samajh na aaye to computer restart karke sirf ek baar start karein. |
| Dashboard par "backend offline" / data nahi aa raha | Backend band hai ya start hi nahi hua | Terminal 1 check karein: `py app.py` chal raha ho aur `Running on http://127.0.0.1:5000` likha ho. Na ho to Hissa 3 dobara karein. |
| Login nahi ho raha | Ghalat username/password | Username `admin` aur password `admin123` hai. Caps Lock check karein, spaces na hon. |
| `ModuleNotFoundError: No module named 'flask'` (ya koi aur) | Libraries install nahi huin, ya `.venv` activate nahi kiya | `cd backend`, phir `.venv\Scripts\activate` (line mein `(.venv)` aana chahiye), phir `pip install -r requirements.txt` dobara chalayein. |
| `npm install` par bohat errors | Internet band hai ya purana `node_modules` kharab hai | Internet check karein. Phir `frontend` folder mein `node_modules` folder delete karke `npm install` dobara chalayein. |
| Live mode start nahi hota / Scapy permission error | Live capture ke liye admin permission aur aksar Npcap chahiye | Pehle **demo mode** se test karein (us ke liye kuch nahi chahiye). Live mode ke liye VS Code ko **Run as Administrator** se kholein aur https://npcap.com se Npcap install karein. Live mode sirf apne/authorized network par chalayein. |
| Browser mein localhost:5173 nahi khulta | Frontend band hai | Terminal 2 mein `npm run dev` chal raha ho aur `Local: http://localhost:5173/` likha ho. Port number ghaur se dekhein — agar 5173 busy tha to Vite 5174 de sakta hai, wahi wala address kholein jo terminal mein likha hai. |

> **Phir bhi masla hal na ho to:** Error ki **aakhri 5-10 lines** parhein — asal wajah aksar wahin likhi hoti hai. Error ka screenshot le kar rakh lein taake supervisor ya dost ko dikha saken.

---

## Hissa 8: Asal Dataset (CICIDS2017) Par Training — Mukammal

Asal CICIDS2017 trained model pehle se `backend/model/model.pkl` mein mojood hai
(Random Forest, accuracy 99.60%, precision 98.78%, recall 99.21%, F1 99.00%).
Aam istemal aur viva demo ke liye dobara training ki zaroorat nahi hai, aur
`py generate_demo_model.py` bilkul na chalayein — wo synthetic model bana kar
asal trained model overwrite kar dega.

Sirf tab dobara train karein jab supervisor khaas tor par kahe. Us surat mein
pehle `backend/model/model.pkl` ki copy alag jagah backup kar lein, phir
CICIDS2017 CSV files `backend/dataset/` mein rakh kar backend terminal mein
(`.venv` activate karke) `py train_model.py` chalayein, naye results note
karein, aur backend dobara start karein (`py app.py`) taake naya model load ho.

> **Note:** Dataset ki files bohat bari hoti hain. Unhein GitHub par upload na karein — `.gitignore` mein dataset/model/database files pehle se ignore ki hui hain.

---

## Quick Checklist (Har baar chalane se pehle)

- [ ] Terminal 1 mein backend chal raha hai? (`Running on http://127.0.0.1:5000`)
- [ ] Terminal 2 mein frontend chal raha hai? (`Local: http://localhost:5173/`)
- [ ] Browser mein http://localhost:5173 khula hai?
- [ ] Login ho gaya hai? (`admin` / `admin123`)
- [ ] Demo monitoring start kar di hai?

Sab par tick hai to project chal raha hai. Mubarak ho!
