"use strict";
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const source=fs.readFileSync("public/app.js","utf8");
const code=source.slice(source.indexOf("function qdStandaloneAnalytics()"),source.indexOf("const QD_COMPLETION_EVENT="));
function harness({embedded=false,saved="",origin="https://audit.quantumdigital.com.au"}={}){
  let children=[],scripts=[],stored=saved;const events=[];
  const elem=()=>({style:{},children:[],append(...items){this.children.push(...items);},setAttribute(){},addEventListener(n,fn){this[n]=fn;}});
  const nav={after(panel){children.push(panel);}};
  const doc={referrer:"https://www.google.com/search?q=private",cookie:"",querySelector(){return nav;},createElement:elem,head:{append(s){scripts.push(s);}}};
  const win={location:{origin,pathname:"/"},dataLayer:[]};win.parent=embedded?{}:win;
  const ctx={window:win,document:doc,URL,qdAttribution:{qd_utm_source:"youtube",qd_utm_medium:"video",qd_utm_campaign:"audit",qd_utm_content:"private"},localStorage:{getItem(){return stored;},setItem(k,v){stored=v;}},Date};
  vm.runInNewContext(code+"\nwindow.analytics=qdDirectAnalytics;",ctx);
  return {win,children,scripts,get stored(){return stored;},events:()=>win.dataLayer.map(a=>Array.from(a)),accept:()=>children[0].children[1].click(),decline:()=>children[0].children[2].click()};
}
const embedded=harness({embedded:true});assert.equal(embedded.children.length,0);embedded.win.analytics.complete();assert.equal(embedded.scripts.length,0);assert.equal(embedded.events().length,0);
const alternate=harness({origin:"https://qd-visibility-checker.onrender.com"});assert.equal(alternate.children.length,0);
const none=harness();assert.equal(none.children.length,1);none.win.analytics.complete();assert.equal(none.scripts.length,0);assert.equal(none.events().length,0);
none.decline();none.win.analytics.complete();assert.equal(none.stored,"denied");assert.equal(none.scripts.length,0);
const approved=harness();approved.accept();assert.equal(approved.scripts.length,1);assert.equal(approved.stored,"granted");assert.match(approved.scripts[0].src,/G-J0S5ZFKCZ1$/);
approved.win.analytics.complete();let events=approved.events();assert.equal(events.filter(e=>e[0]==="event"&&e[1]==="qd_seo_assessment_complete").length,1);const completion=events.find(e=>e[1]==="qd_seo_assessment_complete");
assert.equal(completion[2].page_location,"https://audit.quantumdigital.com.au/?utm_source=youtube&utm_medium=video&utm_campaign=audit");assert.equal(completion[2].page_referrer,"https://www.google.com/");assert.equal(JSON.stringify(events).includes("private"),false);
approved.decline();approved.win.analytics.complete();assert.equal(approved.win["ga-disable-G-J0S5ZFKCZ1"],true);assert.equal(approved.events().filter(e=>e[1]==="qd_seo_assessment_complete").length,1);
const returning=harness({saved:"granted"});assert.equal(returning.scripts.length,1);const optedOut=harness({saved:"denied"});assert.equal(optedOut.scripts.length,0);
const trigger=source.slice(source.indexOf("function qdSendCompletion(){"),source.indexOf("let intakeAttempt=null;"));
const calls=[];const w={parent:null};w.parent=w;const t={window:w,qdDirectAnalytics:{complete(){calls.push(1)}},intakeAttempt:{},QD_PARENT_ORIGINS:[]};
vm.runInNewContext(trigger+"\nqdSendCompletion();qdSendCompletion();",t);assert.equal(calls.length,1);
console.log("Standalone analytics regression checks passed.");
