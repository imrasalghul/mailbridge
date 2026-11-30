// Use the actual operator CLI and installer with a local synthetic npm tree.
// The package body and lock inventory are produced without network access.
const fs = require('node:fs');
const path = require('node:path');
const {run} = require('../../../../scripts/plugins');
const [data, command, target, kind, capabilities, priority, policy] = process.argv.slice(2);
const env = { ...process.env, DATA_DIR: data, MAILBRIDGE_BEHAVIOR_PROFILE: 'modern',
  MAILBRIDGE_PLUGIN_LATE_TOKEN: 'scoped-fixture',
};
function npmRunner({cwd, specifier}) {
  const name = specifier.slice(0, specifier.lastIndexOf('@'));
  const version = specifier.slice(specifier.lastIndexOf('@') + 1);
  const dir = path.join(cwd, 'node_modules', name);
  fs.mkdirSync(dir, {recursive: true});
  const id = name;
  fs.writeFileSync(path.join(dir,'package.json'), JSON.stringify({name,version}));
  fs.writeFileSync(path.join(dir,'writable-fixture'),'original');
  fs.writeFileSync(path.join(dir,'index.js'), fs.readFileSync(path.join(__dirname,'plugin.cjs')));
  fs.writeFileSync(path.join(dir,'mailbridge-plugin.json'), JSON.stringify({apiVersion:1,id,version,type:kind,
    entrypoint:'index.js',failurePolicy:policy || 'fail-closed',priority:Number(priority) || 100,
    config: id === 'late' ? {COUNT:{type:'integer', default:2}} : {},
    secrets: id === 'late' ? {TOKEN:{required:true}} : {},
    capabilities:capabilities ? capabilities.split(',') : []}));
  fs.writeFileSync(path.join(cwd,'package-lock.json'), JSON.stringify({lockfileVersion:3,packages:{
    '':{dependencies:{[name]:version}},
    ['node_modules/'+name]:{version,resolved:'https://registry.example.org/fixture.tgz',integrity:'sha512-Zml4dHVyZQ=='}
  }}));
}
run([command,target],{cwd:data,env,npmRunner}).catch(e=>{if (command === 'test' && process.getuid?.() === 0 && /process-mode plugin health check as root/.test(e.message)) return;
  console.error(e.message);process.exitCode=1;});
