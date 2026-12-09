# Activate automatic baseline email and Drive backup

This feature is opt-in for authorised staff. Public audits and follow-ups do not send email or upload to Drive. Existing local backups work even if cloud delivery fails. The cloud copy is a restorable version-1 JSON project containing the baseline and project identity only, not manual notes or patient data.

## Google setup (one time)
1. Sign in to the Quantum Digital Google account that should own the backups. In My Drive, create a private folder named **QD Website Baseline Assessments**. Copy its folder ID from the URL after /folders/.
2. Open https://script.google.com/ and create a new project named QD Baseline Backup. Replace Code.gs with the repository's integrations/google-apps-script/Code.gs. Save.
3. In Project Settings → Script properties, add QD_BACKUP_FOLDER_ID (folder ID) and QD_BACKUP_WEBHOOK_SECRET (a randomly generated secret at least 32 characters long, preferably 48+). Use a password manager. Do not store either secret in GitHub or Duda.
4. Select authoriseServices and Run. Approve the requested Drive and Mail permissions as the intended owner. This function does not send mail.
5. Deploy → New deployment → Web app. Execute as **Me**; access **Anyone** (only if your Workspace policy permits it). The endpoint must accept unauthenticated HTTP requests from Render; the shared secret inside the POST body protects the receiver. Copy the /exec URL, not the /dev URL. Do not share the webhook secret. If anonymous deployment is blocked, use an authenticated alternative rather than weakening Workspace policy.

## Render setup
In the existing qd-visibility-checker service, Environment, set:
- QD_BACKUP_WEBHOOK_URL = the Google Apps Script /exec URL
- QD_BACKUP_WEBHOOK_SECRET = exactly the same secret as in Script properties
- QD_BACKUP_STAFF_KEY = a DIFFERENT random staff code, at least 24 characters; share securely with authorised staff only.

Save and deploy. The staff code is typed for each baseline, never placed in browser storage. The public audit rate limit remains in effect. Delivery tokens expire after 15 minutes. The receiver checks the secret, locks concurrent writes and uses a unique filename for duplicate protection; ambiguous mail errors are not retried automatically.

## Acceptance test
1. Open /tracker, create a test project for a public website and enter the staff backup code.
2. Capture baseline. Keep the tab open until the status confirms Email: sent and Google Drive: saved.
3. Check the inbox of mark.ryan@quantumdigital.com.au and the private Drive folder. The same JSON is attached and stored. Verify it can be restored in a fresh browser using the existing import facility.
4. Capture follow-up and confirm no extra baseline notification is sent.
5. Confirm ordinary public audits and baselines with no code do not send mail. Test incorrect code and unavailable webhook in staging.

MailApp acceptance does not prove inbox delivery; check inbox/spam. Google quotas and Workspace policy apply. If Drive fails, email is not attempted. If either delivery is uncertain, export manually. No automatic retry or central project database in this release. Rotate both secrets if compromised; remove the Render variables to disable backups.
