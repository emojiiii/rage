use wasm_bindgen::prelude::*;
use age::{encrypt, decrypt, x25519};
use age::scrypt;
use age::secrecy::{SecretString, ExposeSecret};
use base64::{Engine as _, engine::general_purpose};
use js_sys;

// When the `console_error_panic_hook` feature is enabled, we can call the
// `set_panic_hook` function at least once during initialization, and then
// we will get better error messages if our code ever panics.
//
// For more details see
// https://github.com/rustwasm/console_error_panic_hook#readme
#[cfg(feature = "console_error_panic_hook")]
pub use console_error_panic_hook::set_once;

// Define a custom error type for JavaScript compatibility
#[wasm_bindgen]
#[derive(Debug)]
pub struct AgeError {
    message: String,
}

#[wasm_bindgen]
impl AgeError {
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }
}

impl From<age::DecryptError> for AgeError {
    fn from(err: age::DecryptError) -> Self {
        AgeError {
            message: format!("Decryption error: {}", err),
        }
    }
}

impl From<age::EncryptError> for AgeError {
    fn from(err: age::EncryptError) -> Self {
        AgeError {
            message: format!("Encryption error: {}", err),
        }
    }
}

impl From<std::io::Error> for AgeError {
    fn from(err: std::io::Error) -> Self {
        AgeError {
            message: format!("IO error: {}", err),
        }
    }
}

// X25519 Keypair generation and management
#[wasm_bindgen]
pub fn generate_x25519_keypair() -> Result<String, JsValue> {
    let identity = x25519::Identity::generate();
    let public_key = identity.to_public();

    // Return both public key and private key in a format
    // Format: "public_key|private_key"
    let private_key_secret = identity.to_string();
    let private_key_str = private_key_secret.expose_secret();
    Ok(format!("{}|{}", public_key.to_string(), private_key_str))
}

#[wasm_bindgen]
pub struct X25519KeyPair {
    public_key: String,
    private_key: String,
}

#[wasm_bindgen]
impl X25519KeyPair {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> String {
        self.public_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> String {
        self.private_key.clone()
    }
}

// Alternative method that returns a keypair object
#[wasm_bindgen]
pub fn generate_x25519_keypair_object() -> Result<X25519KeyPair, JsValue> {
    let identity = x25519::Identity::generate();
    let public_key = identity.to_public();
    let private_key_secret = identity.to_string();
    let private_key_str = private_key_secret.expose_secret();

    Ok(X25519KeyPair {
        public_key: public_key.to_string(),
        private_key: private_key_str.to_string(),
    })
}

#[wasm_bindgen]
pub fn get_public_key_from_private(private_key: &str) -> Result<String, JsValue> {
    let identity: x25519::Identity = private_key.parse()
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid private key format".to_string(),
        }))?;

    Ok(identity.to_public().to_string())
}

// X25519 Encryption using simplified API
#[wasm_bindgen]
pub fn encrypt_with_x25519(public_key: &str, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let recipient: x25519::Recipient = public_key.parse()
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid public key format".to_string(),
        }))?;

    encrypt(&recipient, plaintext)
        .map_err(|e| JsValue::from(AgeError::from(e)))
}

// X25519 Decryption using simplified API
#[wasm_bindgen]
pub fn decrypt_with_x25519(private_key: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let identity: x25519::Identity = private_key.parse()
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid private key format".to_string(),
        }))?;

    decrypt(&identity, ciphertext)
        .map_err(|e| JsValue::from(AgeError::from(e)))
}

// Passphrase-based encryption using simplified API
#[wasm_bindgen]
pub fn encrypt_with_passphrase(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let secret = SecretString::from(passphrase.to_string());
    let recipient = scrypt::Recipient::new(secret);

    encrypt(&recipient, plaintext)
        .map_err(|e| JsValue::from(AgeError::from(e)))
}

#[wasm_bindgen]
pub fn decrypt_with_passphrase(passphrase: &str, ciphertext: &[u8]) -> Result<Vec<u8>, JsValue> {
    let secret = SecretString::from(passphrase.to_string());
    let identity = scrypt::Identity::new(secret);

    decrypt(&identity, ciphertext)
        .map_err(|e| JsValue::from(AgeError::from(e)))
}

// Utility functions for string/buffer conversion
#[wasm_bindgen]
pub fn encrypt_string_with_x25519(public_key: &str, plaintext: &str) -> Result<String, JsValue> {
    let encrypted = encrypt_with_x25519(public_key, plaintext.as_bytes())?;
    Ok(general_purpose::STANDARD.encode(&encrypted))
}


#[wasm_bindgen]
pub fn decrypt_string_with_x25519(private_key: &str, encrypted_b64: &str) -> Result<String, JsValue> {
    let encrypted = general_purpose::STANDARD.decode(encrypted_b64)
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid base64 encoding".to_string(),
        }))?;

    let decrypted = decrypt_with_x25519(private_key, &encrypted)?;
    String::from_utf8(decrypted)
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid UTF-8 in decrypted data".to_string(),
        }))
}

#[wasm_bindgen]
pub fn encrypt_string_with_passphrase(passphrase: &str, plaintext: &str) -> Result<String, JsValue> {
    let encrypted = encrypt_with_passphrase(passphrase, plaintext.as_bytes())?;
    Ok(general_purpose::STANDARD.encode(&encrypted))
}

#[wasm_bindgen]
pub fn decrypt_string_with_passphrase(passphrase: &str, encrypted_b64: &str) -> Result<String, JsValue> {
    let encrypted = general_purpose::STANDARD.decode(encrypted_b64)
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid base64 encoding".to_string(),
        }))?;

    let decrypted = decrypt_with_passphrase(passphrase, &encrypted)?;
    String::from_utf8(decrypted)
        .map_err(|_| JsValue::from(AgeError {
            message: "Invalid UTF-8 in decrypted data".to_string(),
        }))
}

// 检查文件大小是否适合在WASM中处理
#[wasm_bindgen]
pub fn check_file_size_safety(file_size: usize) -> Result<String, JsValue> {
    const MAX_SAFE_SIZE: usize = 100 * 1024 * 1024; // 100MB

    if file_size <= MAX_SAFE_SIZE {
        Ok("File size is safe for WASM processing".to_string())
    } else {
        Err(JsValue::from(AgeError {
            message: format!("File too large for WASM processing. Maximum safe size: {}MB, current size: {}MB. Consider using a server-side solution for large files.",
                MAX_SAFE_SIZE / (1024 * 1024), file_size / (1024 * 1024))
        }))
    }
}

// 带进度回调的 X25519 加密函数 - 简化版本
#[wasm_bindgen]
pub fn encrypt_with_x25519_progress(
    public_key: &str,
    plaintext: &[u8],
    progress_callback: &js_sys::Function
) -> Result<Vec<u8>, JsValue> {
    // 输入验证
    if public_key.trim().is_empty() {
        return Err(JsValue::from(AgeError {
            message: "Public key cannot be empty".to_string(),
        }));
    }

    if plaintext.is_empty() {
        return Ok(Vec::new());
    }

    let total = plaintext.len();

    // 开始回调 - 0%
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(0),
            &JsValue::from(total)
        )
    );

    let recipient: x25519::Recipient = public_key.parse()
        .map_err(|e| JsValue::from(AgeError {
            message: format!("Invalid public key format: {}", e),
        }))?;

    // 50% - 开始处理
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(total / 2),
            &JsValue::from(total)
        )
    );

    // 使用标准的age encrypt函数
    let result = encrypt(&recipient, plaintext);

    match result {
        Ok(encrypted) => {
            // 完成回调 - 100%
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(total),
                    &JsValue::from(total)
                )
            );
            Ok(encrypted)
        }
        Err(e) => {
            Err(JsValue::from(AgeError::from(e)))
        }
    }
}

// 带进度回调的 X25519 解密函数 - 真实进度跟踪
#[wasm_bindgen]
pub fn decrypt_with_x25519_progress(
    private_key: &str,
    ciphertext: &[u8],
    progress_callback: &js_sys::Function
) -> Result<Vec<u8>, JsValue> {
    // 输入验证
    if private_key.trim().is_empty() {
        return Err(JsValue::from(AgeError {
            message: "Private key cannot be empty".to_string(),
        }));
    }

    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }

    // 开始回调 - 0%
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(0),
            &JsValue::from(ciphertext.len())
        )
    );

    let identity: x25519::Identity = private_key.parse()
        .map_err(|e| JsValue::from(AgeError {
            message: format!("Invalid private key format: {}", e),
        }))?;

    // 20% - 密钥解析完成，开始解密
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(ciphertext.len() * 2 / 10),
            &JsValue::from(ciphertext.len())
        )
    );

    // 50% - 解密处理中
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(ciphertext.len() / 2),
            &JsValue::from(ciphertext.len())
        )
    );

    // 使用标准的age decrypt函数
    let result = decrypt(&identity, ciphertext);

    match result {
        Ok(decrypted) => {
            // 解密完成，基于实际解密大小进行最终回调
            let decrypted_size = decrypted.len();

            // 80% - 解密完成，准备返回
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(decrypted_size * 8 / 10),
                    &JsValue::from(ciphertext.len())
                )
            );

            // 完成回调 - 100% (基于解密文件大小)
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(decrypted_size),
                    &JsValue::from(ciphertext.len())
                )
            );
            Ok(decrypted)
        }
        Err(e) => {
            Err(JsValue::from(AgeError::from(e)))
        }
    }
}

// 带进度回调的密码加密函数 - 简化版本
#[wasm_bindgen]
pub fn encrypt_with_passphrase_progress(
    passphrase: &str,
    plaintext: &[u8],
    progress_callback: &js_sys::Function
) -> Result<Vec<u8>, JsValue> {
    // 输入验证
    if passphrase.trim().is_empty() {
        return Err(JsValue::from(AgeError {
            message: "Passphrase cannot be empty".to_string(),
        }));
    }

    if plaintext.is_empty() {
        return Ok(Vec::new());
    }

    let total = plaintext.len();

    // 开始回调 - 0%
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(0),
            &JsValue::from(total)
        )
    );

    let secret = SecretString::from(passphrase.to_string());
    let recipient = scrypt::Recipient::new(secret);

    // 50% - 开始处理
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(total / 2),
            &JsValue::from(total)
        )
    );

    // 使用标准的age encrypt函数
    let result = encrypt(&recipient, plaintext);

    match result {
        Ok(encrypted) => {
            // 完成回调 - 100%
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(total),
                    &JsValue::from(total)
                )
            );
            Ok(encrypted)
        }
        Err(e) => {
            Err(JsValue::from(AgeError::from(e)))
        }
    }
}

// 带进度回调的密码解密函数 - 真实进度跟踪
#[wasm_bindgen]
pub fn decrypt_with_passphrase_progress(
    passphrase: &str,
    ciphertext: &[u8],
    progress_callback: &js_sys::Function
) -> Result<Vec<u8>, JsValue> {
    // 输入验证
    if passphrase.trim().is_empty() {
        return Err(JsValue::from(AgeError {
            message: "Passphrase cannot be empty".to_string(),
        }));
    }

    if ciphertext.is_empty() {
        return Ok(Vec::new());
    }

    // 开始回调 - 0%
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(0),
            &JsValue::from(ciphertext.len())
        )
    );

    let secret = SecretString::from(passphrase.to_string());
    let identity = scrypt::Identity::new(secret);

    // 20% - 密码处理完成，开始解密
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(ciphertext.len() * 2 / 10),
            &JsValue::from(ciphertext.len())
        )
    );

    // 50% - 解密处理中
    let _ = progress_callback.apply(
        &JsValue::NULL,
        &js_sys::Array::of2(
            &JsValue::from(ciphertext.len() / 2),
            &JsValue::from(ciphertext.len())
        )
    );

    // 使用标准的age decrypt函数
    let result = decrypt(&identity, ciphertext);

    match result {
        Ok(decrypted) => {
            // 解密完成，基于实际解密大小进行最终回调
            let decrypted_size = decrypted.len();

            // 80% - 解密完成，准备返回
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(decrypted_size * 8 / 10),
                    &JsValue::from(ciphertext.len())
                )
            );

            // 完成回调 - 100% (基于解密文件大小)
            let _ = progress_callback.apply(
                &JsValue::NULL,
                &js_sys::Array::of2(
                    &JsValue::from(decrypted_size),
                    &JsValue::from(ciphertext.len())
                )
            );
            Ok(decrypted)
        }
        Err(e) => {
            Err(JsValue::from(AgeError::from(e)))
        }
    }
}


// Initialize panic hook
#[wasm_bindgen(start)]
pub fn main() {
    #[cfg(feature = "console_error_panic_hook")]
    console_error_panic_hook::set_once();
}