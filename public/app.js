"use strict";
// Pass only the campaign metadata needed by the existing QD review form.
// Never send audit URLs, contact information, full referrers or raw click IDs.
const QD_REVIEW_ROUTE="website_visibility_checker";
const QD_REVIEW_URL="https://www.quantumdigital.com.au/seo-review";
const QD_PARENT_ORIGINS=["https://www.quantumdigital.com.au","https://quantumdigital.com.au"];
const QD_UTMS=["utm_source","utm_medium","utm_campaign","utm_term","utm_content"];
function qdCleanCampaign(value){
  const v=String(value||"").trim();
  return v.length<=120 && /^[a-zA-Z0-9_. +~-]+$/.test(v) && !/\b(?:https?|www)\b/i.test(v) && !/\b[0-9]{7,}\b/.test(v)?v:"";
}
function qdCleanHost(value){
  const host=String(value||"").trim().toLowerCase();
  return host.length<=120 && /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(host) && !/(^|\.)quantumdigital\.com\.au$/.test(host) && host!=="qd-visibility-checker.onrender.com"?host:"";
}
function qdCleanAttribution(input){
  const out={};
  for(const k of QD_UTMS){
    const v=qdCleanCampaign(input["qd_"+k]||input[k]);if(v)out["qd_"+k]=v;
  }
  const host=qdCleanHost(input.qd_referrer_host||input.referrer_host);if(host)out.qd_referrer_host=host;
  if(input.qd_gclid||input.gclid)out.qd_gclid="present";
  return out;
}
function qdDirectAttribution(search,referrer){
  const p=Object.fromEntries(new URLSearchParams(search));
  if(!p.qd_referrer_host && referrer){try{p.qd_referrer_host=new URL(referrer).hostname;}catch{}}
  return qdCleanAttribution(p);
}
let qdAttribution=qdDirectAttribution(window.location.search,document.referrer);
function qdReviewHref(){
  const url=new URL(QD_REVIEW_URL);
  url.searchParams.set("qd_capture_route",QD_REVIEW_ROUTE);
  for(const [k,v] of Object.entries(qdAttribution))url.searchParams.set(k,v);
  return url.toString();
}
function qdUpdateReviewLinks(){
  for(const link of document.querySelectorAll("[data-qd-review]"))link.href=qdReviewHref();
}
if(window.parent!==window){
  window.addEventListener("message",event=>{
    if(event.source!==window.parent||!QD_PARENT_ORIGINS.includes(event.origin)||event.data?.type!=="qd:checker-attribution"||!event.data.attribution||typeof event.data.attribution!=="object")return;
    qdAttribution={...qdAttribution,...qdCleanAttribution(event.data.attribution)};
    qdUpdateReviewLinks();
  });
  const requestAttribution=()=>{
    for(const origin of QD_PARENT_ORIGINS)window.parent.postMessage({type:"qd:checker-attribution-request"},origin);
  };
  requestAttribution();
  window.addEventListener("load",requestAttribution,{once:true});
  window.setTimeout(requestAttribution,500);
  window.setTimeout(requestAttribution,1500);
}
qdUpdateReviewLinks();
const $=id=>document.getElementById(id);
const el=(tag,text,cls)=>{const x=document.createElement(tag);if(text!==undefined)x.textContent=text;if(cls)x.className=cls;return x};
let last;
const guide={
"1.01":["Visitors and search crawlers need a working page before they can read its content.","Investigate server or hosting errors and incorrect URLs. For example, a deleted service page can redirect to its closest relevant replacement."],
"18.01":["HTTPS encrypts information sent between the browser and website.","Enable a valid SSL certificate and redirect HTTP addresses to HTTPS."],
"1.02":["A robots.txt file communicates crawling preferences. Its absence is not necessarily an SEO problem.","Check /robots.txt for valid plain text; publish rules only where useful."],
"1.03":["An unintended crawl restriction can prevent Google from retrieving important content.","Check whether a Disallow rule covers a public service page. Remove unintended restrictions, but retain deliberate ones."],
"1.04":["An XML sitemap helps search engines discover preferred website URLs.","Check the sitemap listed in robots.txt or your CMS. Include canonical, indexable pages; a sitemap need not be at /sitemap.xml."],
"2.02":["A noindex directive asks search engines not to include a page in search results.","Remove unintended noindex directives from public treatment pages. Keep intentional restrictions on private or thank-you pages."],
"2.04":["A canonical declaration signals which URL is preferred when similar versions exist. Missing markup alone does not prove an indexing problem.","For a unique treatment page, consider a self-referencing canonical pointing to its preferred HTTPS URL. Check duplicate URL variants and rendered HTML."],
"4.01":["A descriptive page title helps visitors and search engines understand the topic.","Example: replace a generic title such as Home with Orthopaedic Surgeon in Sydney | Practice Name, where accurate."],
"4.03":["A useful description can help people decide whether a search result is relevant. Google may choose different snippet text.","Write a unique summary for each service page, such as information about knee arthritis assessment and treatment options."],
"4.04":["A clear main heading helps readers understand the page and navigate its content.","Example: use Knee Replacement Surgery as the main heading on a relevant treatment page, with descriptive subheadings below."],
"4.08":["Alternative text makes informative images accessible and helps describe their content.","Example: use Diagram of the knee joint for a relevant illustration; use an empty alt attribute for purely decorative images."],
"13.01":["A viewport declaration helps mobile browsers display a page at an appropriate scale.","Enable responsive layout settings in your CMS and test the page on a real phone; a viewport alone does not prove mobile usability."],
"14.01":["Structured data can describe entities and content in a machine-readable format. JSON-LD is one supported format.","Consider accurate Organization, Physician or BreadcrumbList markup where appropriate. Check other supported markup formats and validate eligibility separately."],
"14.02":["Invalid JSON-LD may prevent search engines from interpreting that markup.","Correct missing commas, quotation marks or brackets, then validate the markup. Valid syntax alone does not guarantee rich results."],
"17.02":["Snippet restrictions can limit how content is displayed or reused in supported Google Search features.","Review nosnippet directives on public information pages. Retain deliberate restrictions where necessary."],
"18.02":["Insecure resource references may cause mixed-content problems on HTTPS pages.","Replace HTTP image or script URLs with verified HTTPS versions and inspect the browser security console."],
"1.08":["Important sampled pages should return successful HTTP responses.","Investigate error responses or broken links; redirect retired pages only to relevant replacements."],
"4.01b":["Repeated titles can make distinct pages harder to distinguish.","Give separate hip arthritis and knee arthritis pages distinct, accurate titles."],
"4.03b":["Repeated descriptions provide less page-specific information to searchers.","Write separate summaries for distinct conditions and treatments rather than reusing a generic practice description."],
"3.02":["Internal links help visitors and crawlers discover related pages.","Link a knee arthritis page to appropriate treatment information with descriptive link text."],
"8.03":["Clear contact information helps patients find and contact a practice. This check detects links, not the accuracy of details.","Add a prominent contact page and clickable telephone number where appropriate."],
"2.01":["Public HTML cannot confirm whether Google has indexed a particular URL.","Use authorised Search Console URL Inspection to verify indexing."],
"7.04":["Professional expertise and first-hand experience require contextual assessment.","Review practitioner qualifications, authorship and evidence of clinical involvement; do not infer expertise from markup alone."],
"9.03":["A small website crawl cannot establish the quality of external links.","Review referring websites using authorised or specialist backlink data when available."],
"11.01":["This crawl cannot verify ownership or status of a Google Business Profile.","Review the profile with an authorised practice representative and check published details."],
"19.01":["Actual Google impressions are private performance data.","Connect an authorised Search Console property to measure impressions."],
"17.09":["A public HTML sample cannot establish citations in AI Overviews.","Conduct separate, dated query-level observations; results may vary by location and search context."],
"21.05":["Clinical accuracy cannot be established by automated HTML checks.","Arrange review by a suitably qualified medical professional using current evidence."]
};
Object.assign(guide,{"4.05":["Subheadings help readers scan longer pages. Short pages may not need them.","For longer treatment pages, add sections such as Who is suitable? and What happens after treatment?"],"4.06":["Empty primary headings provide no useful description of the page.","Replace empty headings with accurate, descriptive text."]});
function block(parent,label,text){const p=el("p",undefined,"explain");p.append(el("strong",label+" "),document.createTextNode(text));parent.append(p);}
function finding(f,expanded=false){const item=el("article",undefined,"finding report-finding");const g=guide[f.id]||["This check evaluates a limited aspect of the sampled website.",f.recommendation];const header=el("div",undefined,"finding-header");header.append(el("h3",f.name),el("span",f.status==="Review"?f.priority+" priority":f.status,f.status==="Pass"?"tag tag-pass":f.status==="Review"?"tag tag-review":"tag tag-unknown"));item.append(header);block(item,"What this means:",g[0]);if(f.status==="Pass"){block(item,"Result:", "The sampled check passed. No corrective action is indicated by this test.");}else if(f.status==="Review"){block(item,"Suggested action:",g[1]);}else{block(item,"How to verify:",g[1]);}const evidence=el("details",undefined,"evidence");evidence.open=expanded;evidence.append(el("summary","Assessment evidence"),el("p",f.evidence,"small"));item.append(evidence);return item;}
function render(data){
last=data;const report=$("report");report.replaceChildren();report.hidden=false;
const verified=data.findings.filter(f=>f.status!=="Not verified"),passed=verified.filter(f=>f.status==="Pass"),issues=verified.filter(f=>f.status==="Review"),unknown=data.findings.length-verified.length;
const score=verified.length?Math.round(100*passed.length/verified.length):null;
const panel=el("section",undefined,"panel report-overview");report.append(panel);
panel.append(el("div","QUANTUM DIGITAL / WEBSITE READINESS REPORT","report-kicker"),el("h2","1. Executive summary"),el("p",data.url,"report-url"));
const grid=el("div",undefined,"grid");for(const [label,value,cls] of [["Verified checks passed",score===null?"N/V":score+"%",""],["Pages sampled",data.pages.length,""],["Items to review",issues.length,"metric-review"],["Not verified",unknown,""]]){const m=el("div",undefined,"metric "+cls);m.append(el("span",label),el("strong",value));grid.append(m);}panel.append(grid);
panel.append(el("p","The readiness percentage is an unweighted pass rate across verified checks, not a Google ranking or visibility score. Unverified checks are excluded.","small"),el("p",data.scope,"small"));
panel.id="report-section-1";
const chapters=["Executive summary","Priority action plan","Technical SEO","Website performance","On-page SEO","Website architecture","Medical credibility","Structured data","Detailed findings","Assessment limitations","Next steps"];
const nav=el("nav",undefined,"report-nav");nav.setAttribute("aria-label","Report contents");for(let i=0;i<chapters.length;i++){const a=el("a",String(i+1)+". "+chapters[i]);a.href="#report-section-"+(i+1);nav.append(a);}panel.append(nav);if(data.generated_at)panel.append(el("p","Assessment date: "+new Date(data.generated_at).toLocaleString("en-AU",{timeZone:"Australia/Sydney"})+" (Sydney time)","small"));
const perf=el("section",undefined,"panel");perf.id="report-section-4";perf.append(el("h2","4. Website performance"),el("p","Lighthouse tests the submitted page only. Laboratory results vary with test conditions and are not actual Google rankings.","small"));
const pd=data.performance_details||{mobile:Number.isFinite(data.performance)?{score:data.performance}:null,desktop:null};
const performanceGrid=el("div",undefined,"performance-grid");for(const [device,d] of Object.entries(pd)){const card=el("div",undefined,"performance-card");card.append(el("h3",device==="mobile"?"Mobile":"Desktop"));if(!d){card.append(el("p","Not available"));performanceGrid.append(card);continue;}const m=el("div",undefined,"performance-score");m.append(el("strong",d.score+"/100"),el("span",d.score>=90?"Good":d.score>=50?"Needs improvement":"Poor"));card.append(m);const p=el("progress");p.max=100;p.value=d.score;p.setAttribute("aria-label",device+" Lighthouse performance");card.append(p);for(const [key,label,unit,scale] of [["lcp","Largest Contentful Paint","s",1000],["cls","Cumulative Layout Shift","",1],["tbt","Total Blocking Time","ms",1],["fcp","First Contentful Paint","s",1000]]){if(Number.isFinite(d[key]))block(card,label+":",(d[key]/scale).toFixed(key==="cls"?3:unit==="s"?2:0)+(unit?" "+unit:""));}
if(d.opportunities?.length){const list=el("ul");for(const o of d.opportunities)list.append(el("li",o.title+(o.detail?" — "+o.detail:"")));card.append(el("h4","Reported Lighthouse opportunities"),list);}
if(d.field&&Object.keys(d.field).length){card.append(el("h4","Real-user data (where available)"));for(const [key,label,unit,scale] of [["LARGEST_CONTENTFUL_PAINT_MS","LCP","s",1000],["CUMULATIVE_LAYOUT_SHIFT_SCORE","CLS","",100],["INTERACTION_TO_NEXT_PAINT","INP","ms",1]])if(Number.isFinite(d.field[key]))block(card,label+" (75th percentile):",(d.field[key]/scale).toFixed(unit==="ms"?0:2)+(unit?" "+unit:""));}else card.append(el("p","No real-user metrics returned.","small"));performanceGrid.append(card);}perf.append(performanceGrid);
block(perf,"What the metrics mean:","LCP measures main content loading, CLS measures unexpected layout movement, TBT indicates blocked responsiveness in the lab, and FCP measures first visible content. INP measures responsiveness in real-user data when available.");
block(perf,"Possible solutions:","Review oversized images, unnecessary scripts and render-blocking resources. Investigate the specific Lighthouse opportunities before changing the website.");
const priorities={Critical:0,High:1,Medium:2,Low:3};const top=el("section",undefined,"panel");report.append(top);top.id="report-section-2";top.append(el("h2","2. Priority action plan"),el("p","Start with the highest-priority review items. These are prompts for investigation, not confirmed ranking problems.","small"));for(const f of issues.slice().sort((a,b)=>(priorities[a.priority]??4)-(priorities[b.priority]??4)).slice(0,5))top.append(finding(f,true));if(!issues.length)top.append(el("p","No review items among verified checks. Further assessment may still be useful."));
const summary=el("div",undefined,"category-summary");panel.append(summary);summary.append(el("h3","Assessment by category"));const cats=[...new Set(data.findings.map(f=>f.category))];for(const cat of cats){const fs=data.findings.filter(f=>f.category===cat),p=fs.filter(f=>f.status==="Pass").length,r=fs.filter(f=>f.status==="Review").length,u=fs.length-p-r;const row=el("div",undefined,"category-row");row.append(el("strong",cat),el("span",p+" passed · "+r+" review · "+u+" unverified","small"));const track=el("div",undefined,"category-track");for(const [n,c] of [[p,"segment-pass"],[r,"segment-review"],[u,"segment-unknown"]]){if(n){const seg=el("span",undefined,c);seg.style.flexGrow=String(n);track.append(seg);}}track.setAttribute("aria-hidden","true");row.append(track);summary.append(row);}
function chapter(n,groups,description){const section=el("section",undefined,"panel");section.id="report-section-"+n;section.append(el("h2",n+". "+chapters[n-1]),el("p",description,"small"));const fs=data.findings.filter(f=>groups.includes(f.category));for(const f of fs)section.append(finding(f));report.append(section);return section;}
chapter(3,["Technical","Security"],"Crawlability, HTTP availability, security and indexing signals. Actual Google indexing requires authorised data.");
report.append(perf);
chapter(5,["On-page","Media","Mobile"],"Titles, descriptions, heading structure, images and mobile display signals across the sampled pages.");
chapter(6,["Architecture"],"Navigation and internal discovery of important pages.");
chapter(7,["Trust","Medical"],"Observable contact and trust indicators. Professional expertise and clinical accuracy require independent review.");
chapter(8,["Structured data"],"Machine-readable markup presence and syntax; not a complete schema validation.");
const detail=chapter(9,["AI readiness","Authority","Local","Visibility"],"Additional assessment areas and page-level evidence.");
const coverage=el("div",undefined,"coverage");coverage.append(el("h3","Navigation coverage"),el("p",data.sampling_method||"Sampled pages only.","small"));
const table=el("table",undefined,"coverage-table"),head=el("thead"),hr=el("tr");for(const x of ["Page / menu label","Source","Result"]){const th=el("th",x);th.scope="col";hr.append(th);}head.append(hr);table.append(head);const body=el("tbody");
for(const p of data.coverage||data.pages.map(p=>({url:p.url,label:p.url,source:"Sample",status:"Assessed",http_status:p.status}))){const tr=el("tr"),first=el("td");first.append(el("strong",p.label),el("div",p.url,"small"));tr.append(first,el("td",p.source),el("td",p.status+(p.http_status?" · "+p.http_status:"")));body.append(tr);}table.append(body);const wrap=el("div",undefined,"table-wrap");wrap.append(table);coverage.append(wrap);detail.append(coverage);
for(const p of data.pages){const d=el("details",undefined,"category-detail");d.append(el("summary",p.title||p.url));block(d,"URL:",p.url);block(d,"Page title:",p.title||"Not detected");block(d,"Meta description:",p.description||"Not detected");block(d,"H1 headings:",(p.headings||[]).join(" | ")||"Not detected");block(d,"Canonical:",p.canonical||"Not detected");block(d,"Images missing alt:",String(p.missing_alt)+" of "+String(p.images));block(d,"JSON-LD blocks:",String(p.schema)+" ("+String(p.invalid_schema)+" invalid)");if(p.schema_types?.length)block(d,"Detected schema types:",p.schema_types.join(", "));detail.append(d);}
const limitations=el("section",undefined,"panel");limitations.id="report-section-10";limitations.append(el("h2","10. Assessment limitations"),el("p","This report assesses accessible static HTML, not a fully rendered browser crawl. Menu order is inferred from HTML hierarchy and document order, and JavaScript-only navigation may be missed."),el("p","Up to ten menu destinations are selected, plus the submitted page if it is not among those destinations. Blocked, failed, redirected or duplicate destinations may reduce the number assessed. Lighthouse tests only the submitted page."),el("p","Actual search clicks, impressions, rankings, confirmed indexing, backlink quality, clinical accuracy and advertising compliance are not established by this public assessment."));report.append(limitations);
const actions=el("section",undefined,"panel report-actions");report.append(actions);actions.id="report-section-11";actions.append(el("h2","11. Next steps"),el("p","Print or save this report as a PDF, or download the underlying assessment data."));const print=el("button","Print / save as PDF");print.type="button";print.addEventListener("click",()=>window.print());const btn=el("button","Download assessment (JSON)","secondary-button");btn.type="button";btn.addEventListener("click",()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(last,null,2)],{type:"application/json"}));const a=el("a");a.href=u;a.download="quantum-digital-assessment.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);});const next=el("a","Request a personalised review","cta");next.href=qdReviewHref();next.dataset.qdReview="true";next.target="_blank";next.rel="noopener noreferrer";actions.append(print,btn,next,el("p","Optional: request a personalised review for additional insights and recommendations.","small"));
}
let printState=[];window.addEventListener("beforeprint",()=>{printState=[...document.querySelectorAll("#report details")].map(d=>[d,d.open]);for(const [d] of printState)d.open=true;});window.addEventListener("afterprint",()=>{for(const [d,open] of printState)d.open=open;});
// Analytics is optional, standalone only, and never reads form fields.
function qdStandaloneAnalytics(){
  const noop={complete(){}};
  if(window.parent!==window||window.location.origin!=="https://audit.quantumdigital.com.au"||window.location.pathname!=="/")return noop;
  const id="G-J0S5ZFKCZ1", storageKey="qd_checker_analytics_v1";
  let choice="", started=false;
  try{choice=localStorage.getItem(storageKey)||"";}catch{}
  const nav=document.querySelector("main > nav");
  if(!nav)return noop;
  const panel=document.createElement("section");panel.className="panel";panel.id="qd-analytics-preferences";panel.setAttribute("aria-label","Optional website analytics");
  panel.style.cssText="padding:12px 16px;margin:0 0 16px";
  const description=document.createElement("p");description.className="small";description.style.margin="0 0 8px";
  const accept=document.createElement("button");accept.type="button";accept.textContent="Allow analytics";
  const decline=document.createElement("button");decline.type="button";decline.className="secondary-button";decline.textContent="Decline analytics";
  for(const b of [accept,decline])b.style.cssText="padding:8px 12px;margin:0 8px 4px 0;font-size:14px";
  panel.append(description,accept,decline);nav.after(panel);
  const consentDefaults={ad_storage:"denied",ad_user_data:"denied",ad_personalization:"denied",analytics_storage:"denied"};
  const cleanUrl=new URL("https://audit.quantumdigital.com.au/");
  for(const k of ["utm_source","utm_medium","utm_campaign"]){const v=qdAttribution["qd_"+k];if(v)cleanUrl.searchParams.set(k,v);}
  let referrer="";
  try{const u=new URL(document.referrer);if(["http:","https:"].includes(u.protocol))referrer=u.origin+"/";}catch{}
  function tag(){window.dataLayer.push(arguments);}
  function updateLabel(){
    description.textContent=choice==="granted"?"Optional Google Analytics is enabled. You can decline at any time.":choice==="denied"?"Optional Google Analytics is disabled. Your assessment works normally.":"Allow optional Google Analytics to measure visits and completed assessments? Your assessment works whether you allow or decline. Contact details and the website you assess are not sent to Analytics.";
    accept.disabled=choice==="granted";decline.disabled=choice==="denied";
  }
  function start(){
    if(started){window["ga-disable-"+id]=false;tag("consent","update",{...consentDefaults,analytics_storage:"granted"});return;}
    started=true;window["ga-disable-"+id]=false;window.dataLayer=window.dataLayer||[];
    tag("consent","default",consentDefaults);
    tag("consent","update",{...consentDefaults,analytics_storage:"granted"});
    tag("set","ads_data_redaction",true);
    tag("js",new Date());
    tag("config",id,{send_page_view:false,allow_google_signals:false,allow_ad_personalization_signals:false,
      cookie_prefix:"qdchecker",cookie_domain:"audit.quantumdigital.com.au",cookie_flags:"SameSite=Lax;Secure",
      page_location:cleanUrl.href,page_referrer:referrer,page_title:"Website Visibility Checker | Quantum Digital"});
    tag("event","page_view",{send_to:id,page_location:cleanUrl.href,page_referrer:referrer});
    const script=document.createElement("script");script.async=true;script.src="https://www.googletagmanager.com/gtag/js?id="+id;document.head.append(script);
  }
  function select(value){
    choice=value;try{localStorage.setItem(storageKey,value);}catch{}
    if(value==="granted")start();
    else if(started){
      window["ga-disable-"+id]=true;tag("consent","update",consentDefaults);
      // Remove only cookies belonging to this isolated checker analytics tag.
      for(const entry of document.cookie.split(";")){
        const name=entry.split("=")[0].trim();
        if(/^qdchecker_/.test(name)){document.cookie=name+"=; Max-Age=0; Path=/; Secure; SameSite=Lax";document.cookie=name+"=; Max-Age=0; Path=/; Domain=audit.quantumdigital.com.au; Secure; SameSite=Lax";}
      }
    }
    updateLabel();
  }
  accept.addEventListener("click",()=>select("granted"));decline.addEventListener("click",()=>select("denied"));
  updateLabel();if(choice==="granted")start();
  return {complete(){if(started&&choice==="granted")tag("event","qd_seo_assessment_complete",{send_to:id,page_location:cleanUrl.href,page_referrer:referrer});}};
}
let qdDirectAnalytics={complete(){}};
try{qdDirectAnalytics=qdStandaloneAnalytics();}catch{/* Analytics must never prevent an assessment. */}

const QD_COMPLETION_EVENT='qd_seo_assessment_complete';
function qdSendCompletion(){
  if(!intakeAttempt||intakeAttempt.conversionSent)return;
  intakeAttempt.conversionSent=true;
  if(window.parent!==window){
    for(const origin of QD_PARENT_ORIGINS)window.parent.postMessage({type:'qd:checker-assessment-complete'},origin);
  }else{
    try{qdDirectAnalytics.complete();}catch{/* Keep the assessment available if Analytics fails. */}
  }
}
let intakeAttempt=null;
$("audit").addEventListener("input",()=>{if(!$("run").disabled)intakeAttempt=null;});
$("audit").addEventListener("submit",async e=>{
  e.preventDefault();
  if($("run").disabled||!$("audit").reportValidity())return;
  const details={salutation:$("salutation").value,first_name:$("first-name").value.trim(),last_name:$("last-name").value.trim(),email:$("email").value.trim(),mobile:$("mobile").value.trim(),url:$("url").value.trim()};
  if(!intakeAttempt)intakeAttempt={submitted_at:new Date().toISOString(),attribution:{...qdAttribution}};
  $("run").disabled=true;$("report").hidden=true;
  for(const control of $("audit").querySelectorAll("input,select"))control.disabled=true;
  $("status").textContent="Registering your request and checking your website…";
  try{
    const r=await fetch("/api/audit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({...details,submitted_at:intakeAttempt.submitted_at,attribution:intakeAttempt.attribution})});
    const d=await r.json();if(!r.ok)throw Error(d.error||"Assessment failed.");
    render(d);qdSendCompletion();$("status").textContent=d.assessment_recorded===false?"Assessment complete. We could not confirm our saved copy. You can print or download your assessment.":"Assessment complete.";
  }catch(e){$("status").textContent=e.message||"Assessment unavailable.";}
  finally{for(const control of $("audit").querySelectorAll("input,select"))control.disabled=false;$("run").disabled=false;}
});
