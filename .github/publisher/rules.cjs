'use strict';
function classify(files){
 const labels={immediatelyfast:'ImmediatelyFast',iris:'Iris',kilagraph:'KilaGraph',ldlib2:'LowDragLib2',photon:'Photon',qackengine:'qackEngine',sodium:'Sodium',zakoopt:'ZakoOpt'};
 const seen=new Set();
 return files.map(file=>{
 if(!/^[\p{L}\d_+()[\]. -]{1,190}\.jar$/iu.test(file))throw Error('Проверьте имя файла мода.');
 const stem=file.slice(0,-4),tag=stem.match(/-(need|mb|var(\d+)-(\d+))$/i);
 const clean=stem.slice(0,tag?.index??stem.length);
 const short=clean.split(/[-_ ](?=(?:neo)?forge(?:[-_ ]|$)|(?:mc|v)?\d+[.0-9])/i)[0];
 const id='m'+Array.from(short.toLowerCase(),x=>x.codePointAt(0).toString(16)).join('_');
 const group=tag?.[2]?'g'+tag[2]:'',option=group?group+'v'+tag[3]:'';
 const key=option+':'+id;
 if(seen.has(key))throw Error('Две версии одного мода в комплекте. Проверьте сборку.');
 seen.add(key);
 return {id:option?option+'_'+id:id,file,name:labels[short.toLowerCase()]||short.replaceAll('_',' '),version:clean.slice(short.length).replace(/^[-_ ](?:(?:neo)?forge[-_ ])?/i,'').replace(/[-+]((mc)?26\.3)([-+].*)?$/i,'').replace(/^26\.3-/,''),
 required:tag?.[1].toLowerCase()==='need',recommended:tag?.[1].toLowerCase()==='mb',group,option}
 })
}
function activeMods(mods,choices){
 return mods.filter(m=>m.required||(m.group?choices[m.group]===m.option:typeof choices[m.id]==='boolean'?choices[m.id]:m.recommended))
}
if(typeof module!=='undefined')module.exports={classify,activeMods};
