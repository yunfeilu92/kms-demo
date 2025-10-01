package com.example.kms;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.*;

import java.util.HashMap;
import java.util.Map;

/**
 * KMS密钥管理类 - 管理非对称RSA密钥的创建和获取
 */
public class KmsKeyManager {
    private static final Logger logger = LoggerFactory.getLogger(KmsKeyManager.class);
    private final KmsClient kmsClient;
    private String keyId;

    public KmsKeyManager(Region region) {
        this.kmsClient = KmsClient.builder()
                .region(region)
                .build();
    }

    /**
     * 创建用于签名的非对称RSA密钥（默认RSA_2048）
     */
    public String createAsymmetricKey(String keyAlias) {
        return createAsymmetricKey(keyAlias, KeySpec.RSA_2048);
    }

    /**
     * 创建用于签名的非对称RSA密钥
     * 支持RSA_2048, RSA_3072, RSA_4096密钥规格
     */
    public String createAsymmetricKey(String keyAlias, KeySpec keySpec) {
        try {
            // 验证密钥规格
            if (!isValidKeySpec(keySpec)) {
                throw new IllegalArgumentException("Invalid key spec. Must be RSA_2048, RSA_3072, or RSA_4096");
            }

            // 创建密钥
            CreateKeyRequest createKeyRequest = CreateKeyRequest.builder()
                    .keySpec(keySpec)  // RSA密钥规格
                    .keyUsage(KeyUsageType.SIGN_VERIFY)  // 用于签名和验签
                    .description("Asymmetric RSA key (" + keySpec + ") for signing with PSS padding")
                    .build();

            CreateKeyResponse createKeyResponse = kmsClient.createKey(createKeyRequest);
            this.keyId = createKeyResponse.keyMetadata().keyId();
            logger.info("Created KMS key with ID: {}", keyId);

            // 为密钥创建别名
            if (keyAlias != null && !keyAlias.isEmpty()) {
                String aliasName = keyAlias.startsWith("alias/") ? keyAlias : "alias/" + keyAlias;
                CreateAliasRequest aliasRequest = CreateAliasRequest.builder()
                        .aliasName(aliasName)
                        .targetKeyId(keyId)
                        .build();

                try {
                    kmsClient.createAlias(aliasRequest);
                    logger.info("Created alias '{}' for key", aliasName);
                } catch (AlreadyExistsException e) {
                    // 如果别名已存在，更新它指向新密钥
                    UpdateAliasRequest updateRequest = UpdateAliasRequest.builder()
                            .aliasName(aliasName)
                            .targetKeyId(keyId)
                            .build();
                    kmsClient.updateAlias(updateRequest);
                    logger.info("Updated existing alias '{}' to point to new key", aliasName);
                }
            }

            // 添加标签
            Map<String, String> tags = new HashMap<>();
            tags.put("Purpose", "AsymmetricSigning");
            tags.put("Algorithm", "RSASSA-PSS");
            tags.put("KeySpec", keySpec.toString());

            TagResourceRequest tagRequest = TagResourceRequest.builder()
                    .keyId(keyId)
                    .tags(tags.entrySet().stream()
                            .map(entry -> Tag.builder()
                                    .tagKey(entry.getKey())
                                    .tagValue(entry.getValue())
                                    .build())
                            .toArray(Tag[]::new))
                    .build();

            kmsClient.tagResource(tagRequest);
            logger.info("Tagged key with metadata");

            return keyId;

        } catch (Exception e) {
            logger.error("Error creating KMS key", e);
            throw new RuntimeException("Failed to create KMS key", e);
        }
    }

    /**
     * 获取公钥用于客户端验签
     */
    public GetPublicKeyResponse getPublicKey(String keyIdOrAlias) {
        try {
            GetPublicKeyRequest request = GetPublicKeyRequest.builder()
                    .keyId(keyIdOrAlias != null ? keyIdOrAlias : this.keyId)
                    .build();

            GetPublicKeyResponse response = kmsClient.getPublicKey(request);
            logger.info("Retrieved public key for key ID: {}",
                    keyIdOrAlias != null ? keyIdOrAlias : this.keyId);

            return response;

        } catch (Exception e) {
            logger.error("Error getting public key", e);
            throw new RuntimeException("Failed to get public key", e);
        }
    }

    /**
     * 验证密钥规格是否有效
     */
    private boolean isValidKeySpec(KeySpec keySpec) {
        return keySpec == KeySpec.RSA_2048 ||
                keySpec == KeySpec.RSA_3072 ||
                keySpec == KeySpec.RSA_4096;
    }
}