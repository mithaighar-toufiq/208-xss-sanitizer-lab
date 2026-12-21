'use strict';
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
var ALLOWED_TAGS={p:1,b:1,i:1,em:1,strong:1,a:1,ul:1,ol:1,li:1,br:1,code:1,blockquote:1,h3:1,h4:1};
var DROP_WITH_CONTENT={script:1,style:1,iframe:1,object:1,embed:1,form:1,svg:1,math:1,template:1,noscript:1,link:1,meta:1,title:1,textarea:1,button:1,input:1,select:1,video:1,audio:1,source:1,img:1};
function safeHref(value){
  var v=String(value||'').replace(/[\u0000-\u0020\u007f]/g,'');
  if(!v)return null;
  if(/^(https?:|mailto:)/i.test(v))return v;
  if(v.charAt(0)==='/'||v.charAt(0)==='#')return v;
  return null;
}
function sanitize(html){
  var doc=new DOMParser().parseFromString(String(html==null?'':html),'text/html');
  var removed={tags:0,attrs:0};
  function clean(node){
    var children=Array.prototype.slice.call(node.childNodes);
    children.forEach(function(child){
      if(child.nodeType===3)return;
      if(child.nodeType!==1){child.remove();removed.tags++;return;}
      var tag=child.tagName.toLowerCase();
      if(DROP_WITH_CONTENT[tag]){child.remove();removed.tags++;return;}
      clean(child);
      if(!ALLOWED_TAGS[tag]){
        var parent=child.parentNode;
        while(child.firstChild)parent.insertBefore(child.firstChild,child);
        parent.removeChild(child);removed.tags++;
        return;
      }
      Array.prototype.slice.call(child.attributes).forEach(function(attr){
        var name=attr.name.toLowerCase(),keep=false;
        if(tag==='a'&&name==='title')keep=true;
        if(tag==='a'&&name==='href'){
          var ok=safeHref(attr.value);
          if(ok){child.setAttribute('href',ok);keep=true;}
        }
        if(!keep){child.removeAttribute(attr.name);removed.attrs++;}
      });
      if(tag==='a'&&child.getAttribute('href'))child.setAttribute('rel','noopener noreferrer');
    });
  }
  clean(doc.body);
  return{html:doc.body.innerHTML,removedTags:removed.tags,removedAttrs:removed.attrs};
}
function isNeutralized(out){
  var low=String(out).toLowerCase();
  var bad=['<script','<iframe','<svg','<math','<img','<object','<embed','<form','onerror','onclick','onload','onmouseover','onfocus','javascript:','data:text/html','srcdoc','<style','expression('];
  return !bad.some(function(b){return low.indexOf(b)>=0;});
}
var PAYLOADS=[
 {label:'Script tag',value:'<p>Hello</p><script>alert("xss")</scr'+'ipt>'},
 {label:'Image onerror',value:'<img src="x" onerror="alert(1)">Nice photo'},
 {label:'javascript: link',value:'<a href="javascript:alert(1)">Click me</a>'},
 {label:'SVG onload',value:'<svg onload="alert(1)"></svg>Icon'},
 {label:'Div onclick',value:'<div onclick="alert(1)"><b>Bold text</b> in a div</div>'},
 {label:'Iframe srcdoc',value:'<iframe srcdoc="<script>alert(1)</scr'+'ipt>"></iframe>Embedded'},
 {label:'Data URL link',value:'<a href="data:text/html,<script>alert(1)</scr'+'ipt>">Open</a>'},
 {label:'Style injection',value:'<p style="xss:expression(alert(1))">Styled</p><style>body{display:none}</style>'}
];
var CORPUS=PAYLOADS.map(function(p){return p.value;}).concat([
 '<math><mtext><script>alert(1)</scr'+'ipt></mtext></math>Math',
 '<body onload="alert(1)">Body handler',
 '<a href=" JaVaScRiPt:alert(1)">Mixed case scheme</a>',
 '<p>Safe <strong>bold</strong> and <a href="/about" title="About">a safe link</a></p>',
 '<ul><li>One</li><li>Two</li></ul>',
 '<unknown><em>Kept emphasis</em></unknown>',
 '<a href="https://example.com" onclick="alert(1)">Good link, bad handler</a>',
 'Plain text only, no tags at all'
]);
function $(id){return document.getElementById(id);}
function runCompare(){
  var input=$('input').value;
  if(!input.trim()){$('msg').textContent='Type or pick a payload first.';return;}
  $('msg').textContent='';
  /* Vulnerable preview: sandboxed iframe WITHOUT allow-scripts.
     Scripts and event handlers inside cannot execute. */
  $('vulnFrame').srcdoc=input;
  $('beforeCode').textContent=input;
  var res=sanitize(input);
  $('afterRender').innerHTML=res.html;
  $('afterCode').textContent=res.html||'(empty after sanitizing)';
  $('removedInfo').textContent='Removed '+res.removedTags+' element(s) and '+res.removedAttrs+' attribute(s). '+
    (isNeutralized(res.html)?'No active content remains.':'WARNING: active content detected.');
  try{localStorage.setItem('xssLabRuns',String((Number(localStorage.getItem('xssLabRuns'))||0)+1));}catch(e){}
}
function runCorpus(){
  var passed=0;
  $('corpusBody').innerHTML=CORPUS.map(function(payload,i){
    var out=sanitize(payload).html,ok=isNeutralized(out);
    if(ok)passed++;
    return '<tr><td>'+(i+1)+'</td><td>'+esc(payload)+'</td><td>'+esc(out||'(empty)')+'</td>'+
      '<td class="'+(ok?'pass':'fail')+'">'+(ok?'NEUTRALIZED':'FAILED')+'</td></tr>';
  }).join('');
  $('corpusSummary').textContent=passed+' of '+CORPUS.length+' corpus payloads neutralized. '+
    'Safe formatting (bold, lists, safe links) is preserved on purpose - check rows 12 to 14.';
  return passed;
}
$('allowedTags').textContent=Object.keys(ALLOWED_TAGS).join(', ');
$('payloadBtns').innerHTML=PAYLOADS.map(function(p,i){
  return '<button class="payload" data-i="'+i+'">'+esc(p.label)+'</button>';
}).join('');
$('payloadBtns').addEventListener('click',function(ev){
  var i=ev.target.getAttribute('data-i');if(i==null)return;
  $('input').value=PAYLOADS[Number(i)].value;runCompare();
});
$('runBtn').addEventListener('click',runCompare);
$('safeBtn').addEventListener('click',function(){
  $('input').value='<h3>Welcome</h3><p>This is <strong>safe</strong> rich text with <em>emphasis</em> and <a href="/about" title="About us">a safe link</a>.</p><ul><li>First point</li><li>Second point</li></ul>';
  runCompare();
});
$('corpusBtn').addEventListener('click',runCorpus);
function updateCheck(){
  var boxes=document.querySelectorAll('#checklist input[type=checkbox]');
  var done=0;boxes.forEach(function(b){if(b.checked)done++;});
  $('checkProgress').textContent=done+' of '+boxes.length+' checklist items ticked.';
}
$('checklist').addEventListener('change',updateCheck);
$('input').value=PAYLOADS[1].value;
runCompare();updateCheck();
window.__test={sanitize:sanitize,safeHref:safeHref,isNeutralized:isNeutralized,PAYLOADS:PAYLOADS,CORPUS:CORPUS,ALLOWED_TAGS:ALLOWED_TAGS};
