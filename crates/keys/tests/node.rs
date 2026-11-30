use base64::{Engine, engine::general_purpose::STANDARD};
use mailbridge_keys::{PrivateKey, normalize_public_pem};
use serde_json::Value;
use std::process::Command;

#[test]
fn node_rsa_sizes_and_key_encodings_interoperate() {
    let result=Command::new("node").args(["-e",r#"
const crypto=require('node:crypto');
const key=Buffer.from(Array.from({length:32},(_,i)=>i+1));
const keys=[1024,1536,2048].map(modulusLength=>{
  const {privateKey,publicKey}=crypto.generateKeyPairSync('rsa',{modulusLength});
  const pem=(key,type)=>key.export({format:'pem',type});
  const wrap=(oaepHash)=>crypto.publicEncrypt({key:publicKey,oaepHash,padding:crypto.constants.RSA_PKCS1_OAEP_PADDING},key).toString('base64');
  return {pkcs1:pem(privateKey,'pkcs1'),pkcs8:pem(privateKey,'pkcs8'),public:pem(publicKey,'spki'),rsaPublic:pem(publicKey,'pkcs1'),wrapped:wrap('sha256'),wrong:wrap('sha1')};
});
process.stdout.write(JSON.stringify(keys));
"#]).output().unwrap();
    assert!(result.status.success());
    let keys: Vec<Value> = serde_json::from_slice(&result.stdout).unwrap();
    for row in keys {
        let public = row["public"].as_str().unwrap();
        for format in ["pkcs1", "pkcs8"] {
            let key = PrivateKey::from_pem(row[format].as_str().unwrap().as_bytes()).unwrap();
            assert_eq!(key.public_pem().unwrap(), public);
            let ciphertext = STANDARD.decode(row["wrapped"].as_str().unwrap()).unwrap();
            assert_eq!(
                key.decrypt_oaep_sha256(&ciphertext).unwrap().as_slice(),
                (1..=32).collect::<Vec<_>>()
            );
            let wrong = STANDARD.decode(row["wrong"].as_str().unwrap()).unwrap();
            assert!(key.decrypt_oaep_sha256(&wrong).is_err());
        }
        for format in ["public", "rsaPublic", "pkcs1", "pkcs8"] {
            assert_eq!(
                normalize_public_pem(row[format].as_str().unwrap().as_bytes()).unwrap(),
                public
            );
        }
        assert!(PrivateKey::from_pem(public.as_bytes()).is_err());
    }
}
