
import pandas as pd
import os

phishing_emails = [
    {
        "sender": "security@fake-bank.example",
        "subject": "Urgent account verification",
        "body": "Your bank account needs verification. Click the link immediately to avoid suspension. http://fake-bank.example/login",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "support@unknown-mail.example",
        "subject": "Your account is suspended",
        "body": "Your account has been suspended. Verify your details immediately using this link.",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "winner@prize-example.test",
        "subject": "You won a free prize",
        "body": "Congratulations! You have won a prize. Provide your personal information to claim it.",
        "has_link": "No",
        "label": "Phishing"
    },
    {
        "sender": "admin@unknown-login.example",
        "subject": "Password expired",
        "body": "Your password has expired. Click here to restore access immediately.",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "billing@fake-service.example",
        "subject": "Payment failed",
        "body": "Your payment failed. Update your banking information immediately.",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "alert@unknown-security.example",
        "subject": "Security alert",
        "body": "We detected unusual activity. Verify your account details now.",
        "has_link": "No",
        "label": "Phishing"
    },
    {
        "sender": "hr@unknown-company.example",
        "subject": "Salary update required",
        "body": "Submit your bank details immediately to receive your salary update.",
        "has_link": "No",
        "label": "Phishing"
    },
    {
        "sender": "delivery@fake-courier.example",
        "subject": "Package delivery failed",
        "body": "Your package could not be delivered. Pay the additional fee using this link.",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "verify@unknown-mail.example",
        "subject": "Limited time offer",
        "body": "Act now to claim your offer. Enter your personal details through this link.",
        "has_link": "Yes",
        "label": "Phishing"
    },
    {
        "sender": "service@fake-account.example",
        "subject": "Immediate action required",
        "body": "Your account will be permanently closed unless you verify your information.",
        "has_link": "No",
        "label": "Phishing"
    }
]

legitimate_emails = [
    {
        "sender": "teacher@college.example",
        "subject": "Tomorrow's class schedule",
        "body": "Please find the updated class schedule for tomorrow. Contact your teacher if you have questions.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "library@college.example",
        "subject": "Library book reminder",
        "body": "This is a reminder that your borrowed library book is due next week.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "events@college.example",
        "subject": "College event announcement",
        "body": "Our annual college event will take place next Friday. Students are welcome to participate.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "support@company.example",
        "subject": "Your support request",
        "body": "We received your support request. Our team will respond within two working days.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "newsletter@service.example",
        "subject": "Monthly newsletter",
        "body": "Here is your monthly newsletter containing the latest updates and announcements.",
        "has_link": "Yes",
        "label": "Legitimate"
    },
    {
        "sender": "team@project.example",
        "subject": "Project meeting",
        "body": "Our project meeting is scheduled for Monday. Please bring your progress report.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "registrar@college.example",
        "subject": "Exam timetable published",
        "body": "The examination timetable has been published on the college notice board.",
        "has_link": "Yes",
        "label": "Legitimate"
    },
    {
        "sender": "updates@service.example",
        "subject": "Service update",
        "body": "We have updated our service features. You can read the details on our official website.",
        "has_link": "Yes",
        "label": "Legitimate"
    },
    {
        "sender": "manager@company.example",
        "subject": "Weekly team update",
        "body": "Please review the weekly team update attached to this message.",
        "has_link": "No",
        "label": "Legitimate"
    },
    {
        "sender": "helpdesk@college.example",
        "subject": "Password reset confirmation",
        "body": "Your requested password reset has been completed successfully.",
        "has_link": "No",
        "label": "Legitimate"
    }
]

emails = []

for i in range(5):
    for email in phishing_emails:
        emails.append(email.copy())

    for email in legitimate_emails:
        emails.append(email.copy())

df = pd.DataFrame(emails)

df.insert(
    0,
    "email_id",
    [f"EMAIL{i:03d}" for i in range(1, len(df) + 1)]
)

os.makedirs("data", exist_ok=True)

df = df[
    ["email_id", "sender", "subject", "body", "has_link", "label"]
]

df.to_csv("data/emails.csv", index=False)

print("Dataset created successfully!")
print("Total emails:", len(df))
print("\nLabel distribution:")
print(df["label"].value_counts())
print("\nSaved to: data/emails.csv")
