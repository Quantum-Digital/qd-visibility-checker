// Google Apps Script web app: deploy as the owner; never expose the shared secret.
const RECIPIENT = 'mark.ryan@quantumdigital.com.au';

function reply_(email, drive) {
  return ContentService.createTextOutput(JSON.stringify({email:email,drive:drive}))
    .setMimeType(ContentService.MimeType.JSON);
}

function equal_(a,b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff=0;
  for (let i=0;i<a.length;i++) diff |= a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}

function doPost(e) {
  const props=PropertiesService.getScriptProperties();
  const secret=props.getProperty('QD_BACKUP_WEBHOOK_SECRET');
  const folderId=props.getProperty('QD_BACKUP_FOLDER_ID');
  if (!secret || secret.length<32 || !folderId) return reply_('not_configured','not_configured');
  let payload;
  try {
    const raw=e.postData.contents;
    if (!raw || raw.length>1000000) return reply_('not_attempted','not_attempted');
    payload=JSON.parse(raw);
  } catch (_) { return reply_('not_attempted','not_attempted'); }
  if (!equal_(secret,payload.secret)) return reply_('not_attempted','not_attempted');
  const backup=payload.backup;
  const p=backup && backup.project;
  if (!p || backup.version!==1 || !/^[a-f0-9-]{36}$/.test(p.id) ||
      !Array.isArray(p.snapshots) || p.snapshots.length!==1 ||
      typeof p.client!=='string' || typeof p.site!=='string') {
    return reply_('not_attempted','not_attempted');
  }
  const s=p.snapshots[0];
  const date=new Date(s.generated_at);
  if (!Number.isFinite(date.getTime())) return reply_('not_attempted','not_attempted');
  const host=p.site.replace(/^https?:\/\//i,'').split('/')[0].replace(/[^a-zA-Z0-9.-]/g,'-').slice(0,90);
  const stamp=date.toISOString().replace(/[:.]/g,'-');
  const name='QD-baseline-'+host+'-'+stamp+'-'+p.id+'.json';
  const lock=LockService.getScriptLock();
  if (!lock.tryLock(5000)) return reply_('unknown','unknown');
  let file;
  try {
    const folder=DriveApp.getFolderById(folderId);
    const existing=folder.getFilesByName(name);
    if (existing.hasNext()) file=existing.next();
    else {
      const blob=Utilities.newBlob(JSON.stringify(backup,null,2),'application/json',name);
      file=folder.createFile(blob);
      file.setDescription('QD baseline backup: pending email');
    }
  } catch (_) {
    lock.releaseLock();
    return reply_('not_attempted','unknown');
  }
  try {
    const state=file.getDescription();
    if (state==='QD baseline backup: email sent') return reply_('sent','saved');
    // Avoid duplicate messages if a previous invocation stopped at an uncertain point.
    if (state==='QD baseline backup: email sending') return reply_('unknown','saved');
    if (MailApp.getRemainingDailyQuota()<1) return reply_('failed','saved');
    file.setDescription('QD baseline backup: email sending');
    MailApp.sendEmail({
      to:RECIPIENT,
      subject:'Quantum Digital baseline assessment – '+host,
      body:'Client: '+p.client+'\nWebsite: '+p.site+'\nProject: '+p.purpose+'\nBaseline: '+date.toISOString()+
        '\n\nThe restorable baseline JSON is attached and saved in Google Drive.\n'+file.getUrl()+
        '\n\nKeep this file to compare the same website pages after an upgrade.',
      attachments:[file.getBlob()],
      name:'Quantum Digital Website Improvement Tracker'
    });
    file.setDescription('QD baseline backup: email sent');
    return reply_('sent','saved');
  } catch (_) { return reply_('unknown','saved'); }
  finally { lock.releaseLock(); }
}

// Run once in the editor to grant Drive and Mail permissions without sending an email.
function authoriseServices() {
  const id=PropertiesService.getScriptProperties().getProperty('QD_BACKUP_FOLDER_ID');
  if (!id) throw new Error('Set QD_BACKUP_FOLDER_ID first.');
  DriveApp.getFolderById(id).getName();
  MailApp.getRemainingDailyQuota();
}
