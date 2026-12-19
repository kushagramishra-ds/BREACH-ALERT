### **Project Overview**

**Case Study: BreachAlert**

In the modern era, data breaches are inevitable. From LinkedIn to Equifax, billions of records are exposed annually. The danger isn't just the breach itself, but the *delay* in knowing about it. 

"BreachAlert" allows users to subscribe their email addresses to a watch list. The system constantly scans the "Dark Web" (simulated via public breach APIs) and notifies the user instantly if their email/password pair appears in a dump.

As a **Security Software Engineer Intern**, you will build a monitoring service. You will handle sensitive user data (emails), interact with external Security APIs, and build a high-reliability notification system.

---

### **Key Objectives & Technical Architecture**

#### **Phase 1: The Monitoring Engine**
*   **Data Source:** You will integrate with the **Have I Been Pwned (HIBP)** API (or similar alternatives like DeHashed or SpyCloud). 
*   **Rate Limiting:** These APIs have strict rate limits. You must implement a caching layer (using **Redis**) and a queue system to respect these limits while scanning thousands of emails.
*   **The Scan Logic:**
    *   *Ad-Hoc Scan:* When a user adds an email, check it immediately.
    *   *Scheduled Scan:* A nightly Cron job that re-checks all emails against *new* breaches added to the database.

#### **Phase 2: Secure User Dashboard**
*   **Asset Management:** Users can add multiple emails (e.g., personal, work). 
    *   *Verification:* You must verify ownership. Send a "Confirm your subscription" email to the address before allowing it to be monitored (to prevent stalking).
*   **Breach Timeline:** Visualize the history of exposures. Show which data types were leaked (e.g., "Password", "Phone Number", "DOB") for each breach.

#### **Phase 3: Alerting System**
*   **Instant Notifications:** If a new breach is found during a scan, trigger an alert via **SendGrid/Mailgun**.
*   **Actionable Advice:** Don't just scare the user; help them. 
    *   *Logic:* If the breach contained "Passwords", suggest a Password Manager. If it contained "Credit Cards", suggest freezing their credit.

#### **Phase 4: Monetization (Tiers)**
*   **Free:** Monitor 1 Email. Manual Scans only.
*   **Family Plan:** Monitor 5 Emails. Automated Daily Scans + SMS Alerts.

---

### **Prerequisites**

*   **Languages:** Python or Node.js.
*   **Frontend:** React.js.
*   **Backend:** Express/Django/FastAPI.
*   **Database:** SQL (for User accounts), Redis (for API caching).
*   **APIs:** Have I Been Pwned API Key.

---

### **Deliverables**

**1. The GitHub Repository**
*   **Scanner Module:** Isolated logic for talking to the HIBP API.
*   **Queue Worker:** Code for the background job processor.

**2. The Live Application**
*   Deployed and functional.
*   **Privacy First:** Ensure you are NOT storing the results of the breaches permanently in plain text if possible, or explain your data retention policy.

**3. API Integration Guide**
*   Document how you handled the API authentication and rate limiting strategies.

---

### **Project Timeline & Deadlines**

*   **Week 1: Core Monitoring**
    *   *Goal:* Connection.
    *   *Tasks:* Get API Keys. Build the Backend function to query HIBP. Build the "Add Email" flow with verification email logic.

*   **Week 2: The Dashboard**
    *   *Goal:* Visibility.
    *   *Tasks:* Build the User Dashboard. Display the list of breaches returned by the API. Show icons for different data types leaked.

*   **Week 3: Automation & Queues**
    *   *Goal:* Scaling.
    *   *Tasks:* Set up the background scheduler. Implement Redis caching to prevent hitting the API for the same email twice in 24 hours. Build the Email Alert template.

*   **Week 4: Monetization & Security**
    *   *Goal:* Production.
    *   *Tasks:* Implement Stripe for the "Family Plan". Final security audit (ensure user emails are stored securely). Deployment.

## Resource-pack implementation notes
Mock response envelopes are teaching contracts, not a guaranteed live API format. No real leaked credentials included. Email lookups and password hash-range lookups have different privacy properties; do not claim email queries are anonymous. Record scan time and provider AddedDate separately from original breach date.
