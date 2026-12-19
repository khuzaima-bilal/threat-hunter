# Threat Hunter: MITRE ATT&CK Mapper

A browser-based SOC console demo that maps simulated endpoint alerts to MITRE ATT&CK tactics and techniques.

## Features
- Telemetry dashboard: alerts by severity, risk timeline, host risk scores
- Detection alerts queue and monitored endpoint hosts
- MITRE ATT&CK tactic × host heatmap
- Interactive SOC terminal and a built-in engine verification suite
- Login with PBKDF2-SHA256 password hashing, TOTP two-factor codes, recovery codes, lockout and a hash-chained audit log
- Animated radar cursor
- Built-in assistant (rule-based, runs offline) and FAQ

## Tech
HTML, CSS and vanilla JavaScript. No build step.

## Run it
Open `index.html` in a browser, or serve the folder:

    python -m http.server 8000

Then visit http://localhost:8000.

## Email accounts (works in every browser)
1. At console.firebase.google.com create a project, then add a Web app.
2. Under Authentication, enable the **Email/Password** sign-in method.
3. Under Authentication > Settings > Authorized domains, add `YOUR-USERNAME.github.io`.
4. Copy the web app config into `js/config.js` and commit.

This gives email verification and password reset. It replaces the demo login (username, TOTP, recovery codes).

## Limitations
This is a learning project. All telemetry is simulated. Authentication runs entirely in the browser (with a demo authenticator on screen), and without the Firebase setup, accounts are stored in that browser only, so it does not protect real data. A production system must enforce these checks on a server.

## Authors
- Syed Khuzaima Bilal, BS Cyber Security, Air University Islamabad
- Abdullah Ansar, BS Cyber Security, Air University Islamabad

