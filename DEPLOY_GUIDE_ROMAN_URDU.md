# Permanent Website Deploy Guide (Render, Free)

## Tayyari (ho chuki hai)
Is folder mein sab tayyar hai: dashboard build backend/static mein, render.yaml, Procfile, gunicorn.
Online sirf DEMO mode chalega. Live packet capture sirf apne laptop par chalta hai.

## Step 1: GitHub par code dalen
1. github.com par account banayein (agar nahi hai) aur login karein.
2. Upar right corner par + dabayein, "New repository" select karein.
3. Naam likhein: cyber-threat-detection, Public rakhein, "Create repository" dabayein.
4. "uploading an existing file" wale link par click karein.
5. Is folder ki SAARI files/folders drag karke upload karein (backend, frontend, render.yaml, Procfile waghera). Model file 16 MB hai, upload mein thora waqt lagega.
6. Neeche "Commit changes" dabayein.

## Step 2: Render par deploy karein
1. render.com par jayein, "Get Started" dabayein, GitHub se sign up/login karein.
2. Dashboard par "New +" dabayein, "Web Service" select karein.
3. Apni repository cyber-threat-detection select karke "Connect" dabayein.
4. Naam: cyber-threat-detection. Plan: Free select karein.
5. Build Command: pip install -r backend/requirements.txt
6. Start Command: cd backend && gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120
7. "Create Web Service" / "Deploy" dabayein. Pehli dafa 3-6 minute lag sakte hain.
8. Jab "Live" likha aaye to upar diya gaya link kholein, masalan:
   https://cyber-threat-detection.onrender.com

## Step 3: Check karein
1. Link kholein, login karein: admin / admin123
2. Start Demo Monitoring dabayein, alerts aana chahiyein.
3. ML Model panel mein CICIDS2017 aur 99.6% accuracy nazar aani chahiye.

## Zaroori baatein
- Free plan par website 15 minute istemal na ho to so jati hai. Agli dafa khulne mein 30-60 second lag sakte hain, ye normal hai.
- Login sab ke liye admin/admin123 hai, ye sirf demo ke liye hai.
- Database online reset ho sakta hai, purani history hamesha save nahi rehti.
- Teacher ko yehi link bhejein, wo kahin se bhi khol sakenge.
