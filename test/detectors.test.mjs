import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MAX_SCAN_BYTES,MAX_FINDINGS,scanContent } from '../src/detectors.mjs';

// Assemble synthetic indicators rather than committing token-shaped literals.
const alpha='Ab3dE5gH7jK9mN2pQr4sT6vWx8yZ0BcD';
const repeated=(n)=>alpha.repeat(Math.ceil(n/alpha.length)).slice(0,n);
const github=['gh','p','_',repeated(36)].join('');
const fine=['github','_pat_',repeated(22),'_',repeated(59)].join('');
const aws=['AK','IA','AB12CD34EF56GH78'].join('');
const google=['AI','za',repeated(35)].join('');
const pem=['-----BEGIN ','PRIVATE',' KEY-----'].join('');
const openai=['s','k-','proj-',repeated(46)].join('');
const stripe=['sk','_live_',repeated(24)].join('');
const jwt=['ey','J',repeated(15),'.ey','J',repeated(18),'.',repeated(24)].join('');
const assignment=['password',' = "','ThornBranch76!','"'].join('');
const url=['postgres','://','service','Desc',':','Synthet','icPass42','@','example.test/db'].join('');
const byRule=(r,id)=>r.findings.filter(f=>f.ruleId===id);

test('known format indicators produce line and severity, no values',()=>{
  const samples=[github,fine,aws,google,pem,openai,stripe];
  const expected=['github-token','github-token','aws-access-id','google-api-key','private-key-header','openai-token','stripe-secret-key'];
  const result=scanContent(Buffer.from(samples.join('\r\n')));
  assert.equal(result.skipped,false);
  for(const [i,id] of expected.entries()) assert.ok(result.findings.some(f=>f.ruleId===id&&f.severity==='high'&&f.line===i+1));
  const serialized=JSON.stringify(result);
  for(const s of samples) assert.ok(!serialized.includes(s));
  for(const f of result.findings) assert.deepEqual(Object.keys(f).sort(),['line','ruleId','severity']);
});
test('contextual indicators return medium only and suppress duplicate same-rule lines',()=>{
  const bearer=['Bearer ',repeated(24)].join('');
  const result=scanContent([bearer+' '+bearer,jwt,assignment,url].join('\n'));
  assert.deepEqual(byRule(result,'bearer-token'),[{ruleId:'bearer-token',severity:'medium',line:1}]);
  assert.equal(byRule(result,'jwt-token')[0]?.line,2);
  assert.equal(byRule(result,'credential-assignment')[0]?.line,3);
  assert.equal(byRule(result,'credential-url')[0]?.line,4);
  for(const s of [bearer,jwt,assignment,url,'ThornBranch76!','SyntheticPass42']) assert.ok(!JSON.stringify(result).includes(s));
});
test('obvious placeholders, public key markers and environment references do not report generic secrets',()=>{
  const sample=[
    'password = "changeme"',
    'api_key = "YOUR_API_KEY"',
    'secret: "<SECRET>"',
    'access_token = process.env.ACCESS_TOKEN',
    'auth_token = secrets.AUTH_TOKEN',
    'password = "********"',
    'Bearer <TOKEN>',
    'https://example.test/',
    '-----BEGIN PUBLIC KEY-----',
    'sk_test_short',
    'ordinary prose about a password',
  ].join('\n');
  assert.deepEqual(scanContent(sample),{findings:[],skipped:false});
});
test('quoted and bare assignments recognize supported names and report line once',()=>{
  const result=scanContent([
    ['api_key',': ','"A8q-9nKj"'].join(''),
    ['access-token','=','Nm48SxAeF'].join(''),
    ['"client_secret"',': ','"D2sPq5rG"'].join(''),
    ['password','=','"tiny" ','password','=','"more"'].join(''),
  ].join('\n'));
  assert.deepEqual(byRule(result,'credential-assignment').map(x=>x.line),[1,2,3,4]);
});
test('bounds and binary skip statuses are fixed, with no input data returned',()=>{
  for(const [input,reason] of [
    [Buffer.alloc(MAX_SCAN_BYTES+1,0x41),'too-large'],
    ['😀'.repeat(MAX_SCAN_BYTES/2),'too-large'],
    [Buffer.from([0,65,66]),'binary'],
    ['abc\0xyz','binary'],
    [Buffer.from([0xff,0xc3]),'invalid-utf8'],
    ['\ud800','invalid-utf8'],
    [null,'invalid-input']
  ]) assert.deepEqual(scanContent(input),{findings:[],skipped:true,reason});
  assert.equal(scanContent('a'.repeat(MAX_SCAN_BYTES)).skipped,false);
});
test('rejects control-only binary without NUL and preserves supported UTF-8 text',()=>{
  const disallowed = [...Array(32).keys(),127].filter(code=>![9,10,13].includes(code));
  for (const code of disallowed) {
    const expected={findings:[],skipped:true,reason:'binary'};
    const text='synthetic-fixture'+String.fromCharCode(code);
    assert.deepEqual(scanContent(text),expected);
    assert.deepEqual(scanContent(Buffer.from(text)),expected);
  }
  const binary=Buffer.from([1,2,3,127]);
  assert.deepEqual(scanContent(binary),{findings:[],skipped:true,reason:'binary'});
  const clean='Café — revisão ✅\ttext\nmore\r\nend\rnext';
  assert.deepEqual(scanContent(clean),{findings:[],skipped:false});
  assert.deepEqual(scanContent(Buffer.from(clean)),{findings:[],skipped:false});
});
test('finding cap is explicit and retains only safe metadata',()=>{
  const result=scanContent(Array(MAX_FINDINGS+1).fill(github).join('\n'));
  assert.equal(result.skipped,true); assert.equal(result.reason,'finding-limit');
  assert.equal(result.findings.length,MAX_FINDINGS);
  assert.equal(result.findings.at(-1).line,MAX_FINDINGS);
  assert.ok(!JSON.stringify(result).includes(github));
});
test('ref or commit message text is scanned with same policy',()=>{
  const text=['release metadata',github,'ordinary description'].join('\r');
  assert.deepEqual(scanContent(text).findings,[{ruleId:'github-token',severity:'high',line:2}]);
});
