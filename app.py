from flask import Flask, render_template, request, redirect, url_for, session
import imaplib
import email
from email.header import decode_header
import re
import smtplib
from email.mime.text import MIMEText

app = Flask(__name__)
app.secret_key = 'your_secret_key'

SAFE_DOMAINS = ["google.com", "linkedin.com", "jiomart.com", "azafashions.com", "bigbasket.com", "smartinterviews.in"]

def is_suspicious_link(link):
    print("Checking link:", link)  # Debugging line
    for domain in SAFE_DOMAINS:
        if domain in link:
            print(f"Link is from a safe domain: {domain}")  # Debugging line
            return False
    return True

def send_email_alert(receiver_email, suspicious_emails):
    subject = "⚠️ Suspicious Email Detected by CyberGuard"
    body = "CyberGuard found suspicious content in your inbox:\n\n"
    for email_info in suspicious_emails:
        body += f"From: {email_info['from']}\nSubject: {email_info['subject']}\nSuspicious Links:\n"
        for link in email_info['links']:
            body += f"- {link}\n"
        body += "\n"

    msg = MIMEText(body)
    msg['Subject'] = subject
    msg['From'] = receiver_email
    msg['To'] = receiver_email

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(receiver_email, session['email_pass'])
        server.sendmail(receiver_email, receiver_email, msg.as_string())

@app.route('/')
def index():
    return redirect(url_for('welcome'))  # First show welcome page

@app.route('/welcome')
def welcome():
    return render_template('welcome.html')

@app.route('/loginpage')
def login_page():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    email_user = request.form['email']
    email_pass = request.form['password']

    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(email_user, email_pass)
        session['email_user'] = email_user
        session['email_pass'] = email_pass
        return redirect(url_for('home'))
    except imaplib.IMAP4.error:
        return "Invalid credentials. Please try again."

@app.route('/home')
def home():
    email_user = session.get('email_user')
    email_pass = session.get('email_pass')

    suspicious_emails = []

    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(email_user, email_pass)
        mail.select("inbox")
        status, messages = mail.search(None, "ALL")
        mail_ids = messages[0].split()[-10:]  # Check latest 10 mails

        for mail_id in mail_ids:
            status, msg_data = mail.fetch(mail_id, "(RFC822)")
            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email)

            subject, encoding = decode_header(msg["Subject"])[0]
            if isinstance(subject, bytes):
                subject = subject.decode(encoding or "utf-8", errors="ignore")
            from_ = msg.get("From")

            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain":
                        payload = part.get_payload(decode=True)
                        if payload:
                            body += payload.decode(errors="ignore")
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    body += payload.decode(errors="ignore")

            links = list(set(re.findall(r"https?://[^\s\"'>]+", body)))
            print("Extracted Links:", links)  # Debugging line

            # Limit to 5 links maximum from one email
            suspicious_links = [link for link in links if is_suspicious_link(link)]
            suspicious_links = suspicious_links[:5]

            if suspicious_links:
                suspicious_emails.append({
                    "from": from_,
                    "subject": subject,
                    "links": suspicious_links,
                    "threat_level": "High" if len(suspicious_links) >= 3 else "Medium" if len(suspicious_links) == 2 else "Low"
                })

        if suspicious_emails:
            send_email_alert(email_user, suspicious_emails)

        return render_template("home.html", suspicious_emails=suspicious_emails)

    except Exception as e:
        return f"Error: {e}"

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('welcome'))

if __name__ == '__main__':
    app.run(debug=True)
