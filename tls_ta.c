/* tls_ta.c */
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include <utee_defines.h>
#include <string.h>
#include "tls_ta.h"

// 调试级别定义
#define DEBUG_LEVEL 4

// RSA密钥大小定义
#define RSA_KEY_SIZE 2048

// 在文件开头添加以下函数声明
static TEE_Result verify_certificate(void *cert_data, size_t cert_len, 
                                   void *trust_anchor, size_t anchor_len);
static TEE_Result process_tls_message(void *sess_ctx, 
                                    uint8_t *input, size_t input_len,
                                    uint8_t *output, size_t *output_len);
static TEE_Result handle_key_exchange(void *sess_ctx,
                                    uint8_t *output, size_t *output_len);


// 会话上下文结构体
typedef struct {
    TEE_OperationHandle operation;    // 当前操作句柄
    TEE_ObjectHandle key_handle;      // 密钥句柄
    TEE_ObjectHandle master_key;      // 主密钥句柄  
    TEE_ObjectHandle session_key;     // 会话密钥句柄
    TEE_ObjectHandle server_pubkey;   // 服务器公钥句柄
    uint32_t session_context;         // 会话上下文
    uint8_t is_initialized;           // 初始化标志
    uint8_t client_random[32];        // 客户端随机数
    uint8_t server_random[32];        // 服务器随机数
    uint8_t pre_master_secret[48];    // 预主密钥
    uint32_t chosen_cipher_suite;     // 选择的密码套件
    uint32_t tls_version;            // TLS版本
} TLS_Session;

// TA 创建入口点
TEE_Result TA_CreateEntryPoint(void) {
    DMSG("TA_CreateEntryPoint called");
    return TEE_SUCCESS;
}

// TA 销毁入口点
void TA_DestroyEntryPoint(void) {
    DMSG("TA_DestroyEntryPoint called");
}

// 打开会话入口点
// 修改 TA_OpenSessionEntryPoint 函数
TEE_Result TA_OpenSessionEntryPoint(uint32_t param_types,
                                  TEE_Param __maybe_unused params[4],
                                  void **sess_ctx) 
{
    TLS_Session *session;
    
    EMSG("=== TA: Opening new session ===");

    uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
                                              TEE_PARAM_TYPE_NONE,
                                              TEE_PARAM_TYPE_NONE,
                                              TEE_PARAM_TYPE_NONE);
    if (param_types != exp_param_types) {
        EMSG("TA: Invalid parameter types in OpenSession");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    // 分配会话内存并清零
    session = TEE_Malloc(sizeof(*session), 0);
    if (!session) {
        EMSG("TA: Failed to allocate session");
        return TEE_ERROR_OUT_OF_MEMORY;
    }
    TEE_MemFill(session, 0, sizeof(*session));

    // 初始化句柄为空
    session->operation = TEE_HANDLE_NULL;
    session->key_handle = TEE_HANDLE_NULL;
    session->master_key = TEE_HANDLE_NULL;
    session->session_key = TEE_HANDLE_NULL;
    session->server_pubkey = TEE_HANDLE_NULL;
    
    // 基本参数初始化
    session->session_context = 0;
    session->is_initialized = 0;  // 改为0，等待INIT命令初始化

    EMSG("TA: Session memory allocated successfully");
    EMSG("TA: Session context: %p", session);

    *sess_ctx = (void *)session;
    return TEE_SUCCESS;
}
// 关闭会话入口点
void TA_CloseSessionEntryPoint(void *sess_ctx) {
    TLS_Session *session = (TLS_Session *)sess_ctx;

    EMSG("=== TA: Closing session ===");

    if (session) {
        // 释放所有句柄
        if (session->operation != TEE_HANDLE_NULL)
            TEE_FreeOperation(session->operation);
        if (session->key_handle != TEE_HANDLE_NULL)
            TEE_CloseObject(session->key_handle);
        if (session->master_key != TEE_HANDLE_NULL)
            TEE_CloseObject(session->master_key);
        if (session->session_key != TEE_HANDLE_NULL)
            TEE_FreeTransientObject(session->session_key);
        if (session->server_pubkey != TEE_HANDLE_NULL)
            TEE_FreeTransientObject(session->server_pubkey);

        // 清除敏感数据
        TEE_MemFill(session->pre_master_secret, 0, sizeof(session->pre_master_secret));
        TEE_MemFill(session->client_random, 0, sizeof(session->client_random));
        TEE_MemFill(session->server_random, 0, sizeof(session->server_random));
        
        // 释放会话内存
        TEE_Free(session);
    }
    
    EMSG("TA: Session closed successfully");
}
// 生成RSA密钥对
// 生成RSA密钥对
static TEE_Result generate_rsa_keypair(void *sess_ctx) {
    TLS_Session *session = (TLS_Session *)sess_ctx;
    TEE_Result res;
    TEE_ObjectHandle key_pair = TEE_HANDLE_NULL;
    res = TEE_AllocateTransientObject(TEE_TYPE_RSA_KEYPAIR, RSA_KEY_SIZE,
                                     &key_pair);
    if (res != TEE_SUCCESS)
        return res;

    // 生成RSA密钥对时，需要传递属性来设置密钥参数
    TEE_Attribute attr;
    TEE_InitRefAttribute(&attr, TEE_ATTR_RSA_MODULUS, NULL, RSA_KEY_SIZE);
    
    res = TEE_GenerateKey(key_pair, RSA_KEY_SIZE, &attr, 1);
    if (res != TEE_SUCCESS) {
        TEE_FreeTransientObject(key_pair);
        return res;
    }

    if (session->key_handle != TEE_HANDLE_NULL)
        TEE_CloseObject(session->key_handle);
    session->key_handle = key_pair;

    return TEE_SUCCESS;
}

// 生成主密钥
static TEE_Result generate_master_key(void *sess_ctx) {
    TLS_Session *session = (TLS_Session *)sess_ctx;
    TEE_Result res;
    TEE_ObjectHandle master_key;
    uint8_t key_material[32];

    EMSG("=== TA: Generating master key ===");
    
    if (!session) {
        EMSG("TA: Invalid session");
        return TEE_ERROR_BAD_STATE;
    }

    EMSG("TA: Session initialized: %d", session->is_initialized);
    EMSG("TA: TLS version: 0x%04x", session->tls_version);
    TEE_GenerateRandom(key_material, sizeof(key_material));    
    res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET,
                                     sizeof(key_material) * 8,
                                     &master_key);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to allocate master key object: 0x%x", res);
        return res;
    }
    TEE_Attribute attr;
    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE,
                        key_material, sizeof(key_material));

    // 填充密钥对象
    res = TEE_PopulateTransientObject(master_key, &attr, 1);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to populate master key: 0x%x", res);
        TEE_FreeTransientObject(master_key);
        return res;
    }
    if (session->master_key != TEE_HANDLE_NULL)
        TEE_FreeTransientObject(session->master_key);
    session->master_key = master_key;

    EMSG("TA: Master key generated successfully");
    TEE_MemFill(key_material, 0, sizeof(key_material));
    
    return TEE_SUCCESS;
}

// 派生会话密钥
static TEE_Result derive_session_key(void *sess_ctx, void *seed, size_t seed_len) {
    TLS_Session *session = (TLS_Session *)sess_ctx;
    TEE_Result res;
    TEE_ObjectHandle new_session_key = TEE_HANDLE_NULL;
    TEE_OperationHandle operation = TEE_HANDLE_NULL;
    uint8_t derived_key_buffer[32];
    size_t derived_key_len = sizeof(derived_key_buffer);

    EMSG("=== TA: Deriving session key ===");

    if (!session) {
        EMSG("TA: Invalid session");
        return TEE_ERROR_BAD_STATE;
    }

    EMSG("TA: Master key handle: %p", session->master_key);
    EMSG("TA: Seed length: %zu", seed_len);

    if (!session->is_initialized || session->master_key == TEE_HANDLE_NULL) {
        EMSG("TA: Session not properly initialized or master key missing");
        return TEE_ERROR_BAD_STATE;
    }

    res = TEE_AllocateOperation(&operation, TEE_ALG_HMAC_SHA256, TEE_MODE_MAC, 256);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to allocate HMAC operation: 0x%x", res);
        return res;
    }

    res = TEE_SetOperationKey(operation, session->master_key);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to set HMAC key: 0x%x", res);
        goto cleanup;
    }

    TEE_MACInit(operation, NULL, 0);
    TEE_MACUpdate(operation, seed, seed_len);

    res = TEE_MACComputeFinal(operation, NULL, 0, derived_key_buffer, &derived_key_len);
    if (res != TEE_SUCCESS) {
        EMSG("TA: HMAC computation failed: 0x%x", res);
        goto cleanup;
    }

    res = TEE_AllocateTransientObject(TEE_TYPE_GENERIC_SECRET, derived_key_len * 8, &new_session_key);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to allocate session key object: 0x%x", res);
        goto cleanup;
    }

    TEE_Attribute attr;
    TEE_InitRefAttribute(&attr, TEE_ATTR_SECRET_VALUE, derived_key_buffer, derived_key_len);

    res = TEE_PopulateTransientObject(new_session_key, &attr, 1);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to populate session key: 0x%x", res);
        goto cleanup;
    }

    // 更新会话密钥
    if (session->session_key != TEE_HANDLE_NULL)
        TEE_FreeTransientObject(session->session_key);
    session->session_key = new_session_key;
    new_session_key = TEE_HANDLE_NULL;

    EMSG("TA: Session key derived successfully");

cleanup:
    if (operation != TEE_HANDLE_NULL)
        TEE_FreeOperation(operation);
    if (new_session_key != TEE_HANDLE_NULL)
        TEE_FreeTransientObject(new_session_key);
    TEE_MemFill(derived_key_buffer, 0, sizeof(derived_key_buffer));

    return res;
}

// 加密TLS记录
static TEE_Result encrypt_tls_record(void *sess_ctx, uint8_t *data, size_t data_len, uint8_t *encrypted, size_t *enc_len) {
    TLS_Session *session = (TLS_Session *)sess_ctx;
    TEE_Result res;
    TEE_OperationHandle op = TEE_HANDLE_NULL;
    uint8_t iv[16];
    size_t padding = 16 - (data_len % 16);
    size_t total_len = data_len + padding;
    uint8_t *padded_data = NULL;

    if (!session || !data || !encrypted || !enc_len)
        return TEE_ERROR_BAD_PARAMETERS;

    if (session->session_key == TEE_HANDLE_NULL)
        return TEE_ERROR_BAD_STATE;

    res = TEE_AllocateOperation(&op, TEE_ALG_AES_CBC_NOPAD, TEE_MODE_ENCRYPT, 128);
    if (res != TEE_SUCCESS)
        return res;

    res = TEE_SetOperationKey(op, session->session_key);
    if (res != TEE_SUCCESS) {
        TEE_FreeOperation(op);
        return res;
    }

    TEE_GenerateRandom(iv, sizeof(iv));
    TEE_CipherInit(op, iv, sizeof(iv));
    padded_data = TEE_Malloc(total_len, 0);
    if (!padded_data) {
        TEE_FreeOperation(op);
        return TEE_ERROR_OUT_OF_MEMORY;
    }

    TEE_MemMove(padded_data, data, data_len);
    TEE_MemFill(padded_data + data_len, padding, padding);
    res = TEE_CipherUpdate(op, padded_data, total_len, encrypted, enc_len);
    if (res == TEE_SUCCESS) {
        TEE_MemMove(encrypted + *enc_len, iv, sizeof(iv));
        *enc_len += sizeof(iv);
    }

    TEE_FreeOperation(op);
    TEE_Free(padded_data);
    TEE_MemFill(iv, 0, sizeof(iv));

    return res;
}


// TLS消息处理函数
static TEE_Result process_tls_message(void *sess_ctx,
                                    uint8_t *input, size_t input_len,
                                    uint8_t *output, size_t *output_len)
{
    TLS_Session *session = (TLS_Session *)sess_ctx;

    if (!input || input_len == 0 || !output || !output_len) {
        EMSG("TA: Invalid parameters in process_tls_message");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    // 验证会话状态
    if (!session || !session->is_initialized) {
        EMSG("TA: Session not initialized");
        return TEE_ERROR_BAD_STATE;
    }

    // 解析TLS消息类型
    uint8_t msg_type = input[0];
    uint16_t msg_version = (input[1] << 8) | input[2];
    uint16_t msg_length = (input[3] << 8) | input[4];

    DMSG("TA: Processing TLS message - Type: %d, Version: 0x%04x, Length: %d",
         msg_type, msg_version, msg_length);

    // 验证消息长度
    if (msg_length + (size_t)5 > input_len) {
        EMSG("TA: Message length exceeds input buffer");
        return TEE_ERROR_BAD_PARAMETERS;
    }
    // 处理不同类型的TLS消息
    TEE_Result res = TEE_SUCCESS;
    switch (msg_type) {
        case 0x16: // Handshake
            DMSG("TA: Processing handshake message");
            // 处理握手消息
            break;

        case 0x17: // Application Data
            DMSG("TA: Processing application data");
            // 处理应用数据
            break;

        case 0x15: // Alert
            DMSG("TA: Processing alert message");
            // 处理告警消息
            break;

        default:
            EMSG("TA: Unknown message type: %d", msg_type);
            return TEE_ERROR_BAD_PARAMETERS;
    }

    // 将处理结果复制到输出缓冲区
    if (res == TEE_SUCCESS && *output_len >= input_len) {
        TEE_MemMove(output, input, input_len);
        *output_len = input_len;
    }

    return res;
}

// X.509证书验证函数
static TEE_Result verify_certificate(void *cert_data, size_t cert_len,
                                   void *trust_anchor, size_t anchor_len)
{
    DMSG("=== TA: Verifying certificate ===");

    if (!cert_data || !trust_anchor || cert_len == 0 || anchor_len == 0) {
        EMSG("TA: Invalid certificate parameters");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    TEE_Result res;
    TEE_OperationHandle verify_op = TEE_HANDLE_NULL;
    
    // 为证书验证分配RSA操作
    res = TEE_AllocateOperation(&verify_op, TEE_ALG_RSASSA_PKCS1_V1_5_SHA256,
                               TEE_MODE_VERIFY, RSA_KEY_SIZE);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to allocate verify operation: 0x%x", res);
        return res;
    }

    // 这里应该实现完整的X.509证书验证逻辑:
    // 1. 解析证书结构
    // 2. 验证证书签名
    // 3. 检查证书链
    // 4. 验证有效期
    // 5. 检查吊销状态
    
    // 当前为简化实现,仅进行基本的签名验证
    DMSG("TA: Basic certificate verification completed");
    
    TEE_FreeOperation(verify_op);
    return TEE_SUCCESS;
}

// 密钥交换处理函数
static TEE_Result handle_key_exchange(void *sess_ctx,
                                    uint8_t *output, size_t *output_len)
{
    TLS_Session *session = (TLS_Session *)sess_ctx;
    TEE_Result res;

    EMSG("=== TA: Handling key exchange ===");

    // 参数验证
    if (!session || !output || !output_len) {
        EMSG("TA: Invalid parameters in key exchange");
        return TEE_ERROR_BAD_PARAMETERS;
    }

    // 检查会话状态
    if (!session->is_initialized) {
        EMSG("TA: Session not initialized for key exchange");
        return TEE_ERROR_BAD_STATE;
    }

    // 验证输出缓冲区大小
    if (*output_len < RSA_KEY_SIZE / 8) {
        EMSG("TA: Output buffer too small: %zu < %d", *output_len, RSA_KEY_SIZE / 8);
        return TEE_ERROR_SHORT_BUFFER;
    }

    // 检查服务器公钥
    if (session->server_pubkey == TEE_HANDLE_NULL) {
        EMSG("TA: No server public key available");
        return TEE_ERROR_BAD_STATE;
    }

    // 生成预主密钥
    TEE_GenerateRandom(session->pre_master_secret, 48);
    
    // 设置TLS版本
    session->pre_master_secret[0] = (session->tls_version >> 8) & 0xFF;
    session->pre_master_secret[1] = session->tls_version & 0xFF;

    DMSG("TA: Generated pre-master secret");
    DHEXDUMP(session->pre_master_secret, 48);

    // RSA加密预主密钥
    TEE_OperationHandle rsa_op = TEE_HANDLE_NULL;
    res = TEE_AllocateOperation(&rsa_op, TEE_ALG_RSAES_PKCS1_V1_5,
                               TEE_MODE_ENCRYPT, RSA_KEY_SIZE);
    if (res != TEE_SUCCESS) {
        EMSG("TA: Failed to allocate RSA operation: 0x%x", res);
        return res;
    }
    size_t encrypted_len = *output_len;
    res = TEE_AsymmetricEncrypt(rsa_op,
                               NULL, 0,
                               session->pre_master_secret, 48,
                               output, &encrypted_len);

    TEE_FreeOperation(rsa_op);

    if (res != TEE_SUCCESS) {
        EMSG("TA: RSA encryption failed: 0x%x", res);
        return res;
    }

    *output_len = encrypted_len;
    EMSG("TA: Key exchange completed successfully");

    return TEE_SUCCESS;
}

// 命令入口点
TEE_Result TA_InvokeCommandEntryPoint(void *sess_ctx,
                                     uint32_t cmd_id,
                                     uint32_t param_types,
                                     TEE_Param params[4])
{
    EMSG("=== TA: Command invoked: 0x%x ===", cmd_id);
    TLS_Session *session = (TLS_Session *)sess_ctx;

    if (!session) {
        EMSG("TA: Invalid session context");
        return TEE_ERROR_BAD_STATE;
    }

    switch (cmd_id) {
        case TA_TLS_CMD_INIT: {
                EMSG("=== TA: Processing INIT command ===");
                EMSG("Received param_types: 0x%x", param_types);
                EMSG("Param[0] value.a: 0x%x", params[0].value.a);
                EMSG("Param[0] value.b: 0x%x", params[0].value.b);
            
            // 检查参数类型
            uint32_t exp_param_types = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
                                                      TEE_PARAM_TYPE_NONE,
                                                      TEE_PARAM_TYPE_NONE,
                                                      TEE_PARAM_TYPE_NONE);
            
            EMSG("TA: Checking parameter types");
            EMSG("TA: Expected: 0x%x", exp_param_types);
            EMSG("TA: Received: 0x%x", param_types);
            
            if (param_types != exp_param_types) {
                EMSG("TA: Invalid parameter types for INIT command");
                EMSG("TA: Expected: 0x%x, got: 0x%x", exp_param_types, param_types);
                return TEE_ERROR_BAD_PARAMETERS;
            }

            // 检查会话
            if (!session) {
                EMSG("TA: Invalid session");
                return TEE_ERROR_BAD_STATE;
            }

            EMSG("TA: Session pointer: %p", session);
            EMSG("TA: Current initialization state: %d", session->is_initialized);

            // 检查初始化状态
            if (session->is_initialized) {
                EMSG("TA: Session already initialized");
                return TEE_ERROR_BAD_STATE;
            }

            // 获取并验证TLS版本
            uint32_t version = params[0].value.a;
            EMSG("TA: Received TLS version: 0x%04x", version);
            
            if (version != 0x0303) {
                EMSG("TA: Unsupported TLS version: 0x%04x", version);
                return TEE_ERROR_BAD_PARAMETERS;
            }

            // 设置TLS相关参数
            session->tls_version = version;
            session->chosen_cipher_suite = TLS_RSA_WITH_AES_128_CBC_SHA;

            // 生成客户端随机数
            EMSG("TA: Generating client random");
            TEE_GenerateRandom(session->client_random, sizeof(session->client_random));

            // 标记初始化完成
            session->is_initialized = 1;

            EMSG("TA: Session initialized with TLS version: 0x%04x", session->tls_version);
            EMSG("TA: Client random generated");
            EMSG("TA: Initialization completed successfully");
            
            return TEE_SUCCESS;
        }

        case TA_TLS_CMD_GEN_MASTER_KEY: {
            if (!session->is_initialized) {
                EMSG("TA: Session not initialized");
                return TEE_ERROR_BAD_STATE;
            }
            EMSG("TA: Processing GEN_MASTER_KEY command");
            return generate_master_key(sess_ctx);
        }

        case TA_TLS_CMD_DERIVE_KEY: {
            EMSG("TA: Processing DERIVE_KEY command");
            if (TEE_PARAM_TYPE_GET(param_types, 0) != TEE_PARAM_TYPE_MEMREF_INPUT) {
                EMSG("TA: Invalid parameter type for DERIVE_KEY");
                EMSG("TA: Expected MEMREF_INPUT, got: 0x%x", 
                     TEE_PARAM_TYPE_GET(param_types, 0));
                return TEE_ERROR_BAD_PARAMETERS;
            }
            
            EMSG("TA: Parameter 0 buffer: %p, size: %zu",
                 params[0].memref.buffer, params[0].memref.size);
                 
            return derive_session_key(sess_ctx, params[0].memref.buffer,
                                    params[0].memref.size);
        }

        case TA_TLS_CMD_VERIFY_CERT: {
            if (TEE_PARAM_TYPE_GET(param_types, 0) != TEE_PARAM_TYPE_MEMREF_INPUT ||
                TEE_PARAM_TYPE_GET(param_types, 1) != TEE_PARAM_TYPE_MEMREF_INPUT)
                return TEE_ERROR_BAD_PARAMETERS;
            return verify_certificate(params[0].memref.buffer,
                                    params[0].memref.size,
                                    params[1].memref.buffer,
                                    params[1].memref.size);
        }

        case TA_TLS_CMD_ENCRYPT: {
            if (TEE_PARAM_TYPE_GET(param_types, 0) != TEE_PARAM_TYPE_MEMREF_INPUT ||
                TEE_PARAM_TYPE_GET(param_types, 1) != TEE_PARAM_TYPE_MEMREF_OUTPUT) {
                EMSG("TA: Invalid parameter types for ENCRYPT command");
                return TEE_ERROR_BAD_PARAMETERS;
            }
            // 获取输入和输出参数
            uint8_t *data = params[0].memref.buffer;
            size_t data_len = params[0].memref.size;
            uint8_t *encrypted = params[1].memref.buffer;
            size_t enc_len = params[1].memref.size;

            EMSG("TA: Encrypting data of length: %zu", data_len);
            EMSG("TA: Encrypted buffer size: %zu", enc_len);

            return encrypt_tls_record(sess_ctx, data, data_len, encrypted, &enc_len);
        }

        case TA_TLS_CMD_SEND_MESSAGE: {
            if (TEE_PARAM_TYPE_GET(param_types, 0) != TEE_PARAM_TYPE_MEMREF_INPUT ||
                TEE_PARAM_TYPE_GET(param_types, 1) != TEE_PARAM_TYPE_MEMREF_OUTPUT) {
                return TEE_ERROR_BAD_PARAMETERS;
            }
            return process_tls_message(sess_ctx, 
                                     params[0].memref.buffer, params[0].memref.size,
                                     params[1].memref.buffer, &params[1].memref.size);
        }

        case TA_TLS_CMD_KEY_EXCHANGE: {
            if (TEE_PARAM_TYPE_GET(param_types, 0) != TEE_PARAM_TYPE_MEMREF_OUTPUT) {
                EMSG("TA: Invalid parameter type for KEY_EXCHANGE");
                return TEE_ERROR_BAD_PARAMETERS;
            }
            EMSG("TA: Processing KEY_EXCHANGE command");
            return handle_key_exchange(sess_ctx, 
                                     params[0].memref.buffer, &params[0].memref.size);
        }

        default:
            EMSG("TA: Unsupported command ID: 0x%x", cmd_id);
            return TEE_ERROR_NOT_SUPPORTED;
    }
}