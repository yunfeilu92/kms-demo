package com.example.kms;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.model.GetPublicKeyResponse;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

/**
 * 主程序 - 演示AWS KMS非对称密钥的完整使用流程
 * 包括：创建密钥、云端签名、端侧验签
 */
public class Main {
    private static final Logger logger = LoggerFactory.getLogger(Main.class);
    
    // 测试配置类
    static class TestConfig {
        String keyAlias;
        String keySpec;
        SigningAlgorithmSpec signingAlgo;
        String hashAlgo;
        
        TestConfig(String keyAlias, String keySpec, SigningAlgorithmSpec signingAlgo, String hashAlgo) {
            this.keyAlias = keyAlias;
            this.keySpec = keySpec;
            this.signingAlgo = signingAlgo;
            this.hashAlgo = hashAlgo;
        }
    }

    // 配置参数（可以从环境变量或配置文件读取）
    private static final Region REGION = Region.US_EAST_1;  // 修改为你的AWS区域

    public static void main(String[] args) {
        System.out.println("===========================================");
        System.out.println("   AWS KMS 非对称密钥签名/验签 Demo");
        System.out.println("   测试所有RSA密钥规格和哈希算法组合");
        System.out.println("===========================================\n");

        try {
            String message = "Hello World";
            System.out.println("测试消息: " + message);
            System.out.println();

            // 定义测试组合
            TestConfig[] testConfigs = {
            // RSA 2048
            new TestConfig("alias/geelyrsa", "RSA_2048", SigningAlgorithmSpec.RSASSA_PSS_SHA_256, "SHA-256"),
            
            // RSA 3072
            new TestConfig("alias/geelyrsa_rsa_3072", "RSA_3072", SigningAlgorithmSpec.RSASSA_PSS_SHA_256, "SHA-256"),
            new TestConfig("alias/geelyrsa_rsa_3072", "RSA_3072", SigningAlgorithmSpec.RSASSA_PSS_SHA_384, "SHA-384"),
            
            // RSA 4096
            new TestConfig("alias/geelyrsa_rsa_4096", "RSA_4096", SigningAlgorithmSpec.RSASSA_PSS_SHA_256, "SHA-256"),
            new TestConfig("alias/geelyrsa_rsa_4096", "RSA_4096", SigningAlgorithmSpec.RSASSA_PSS_SHA_384, "SHA-384"),
            new TestConfig("alias/geelyrsa_rsa_4096", "RSA_4096", SigningAlgorithmSpec.RSASSA_PSS_SHA_512, "SHA-512"),
        };

        int successCount = 0;
        int totalCount = testConfigs.length;
        long totalLatency = 0;
        long maxLatency = 0;
        long minLatency = Long.MAX_VALUE;

        for (TestConfig config : testConfigs) {
            System.out.println("\n" + "=".repeat(60));
            System.out.println("测试组合: " + config.keySpec + " + " + config.hashAlgo);
            System.out.println("密钥别名: " + config.keyAlias);
            System.out.println("签名算法: " + config.signingAlgo);
            System.out.println("=".repeat(60));

            try {
                // 初始化服务
                KmsKeyManager keyManager = new KmsKeyManager(REGION);
                CloudSigningService signingService = new CloudSigningService(REGION, config.keyAlias);
                ClientVerificationService verificationService = new ClientVerificationService();

                // 导出并加载公钥
                String publicKeyPath = "./public_keys/public_key_" + config.keySpec.toLowerCase() + ".pem";
                System.out.println("\n[1] 导出公钥...");
                GetPublicKeyResponse publicKeyResponse = keyManager.getPublicKey(config.keyAlias);
                PublicKeyManager.exportPublicKeyFromKms(publicKeyResponse, publicKeyPath,
                        PublicKeyManager.KeyFormat.PEM);
                System.out.println("✅ 公钥已导出到: " + publicKeyPath);

                // 加载公钥
                verificationService.setPublicKeyFromFile(publicKeyPath);
                System.out.println("✅ 公钥加载成功");

                // 签名
                System.out.println("\n[2] 云端签名...");
                CloudSigningService.SigningResult signingResult = signingService.signMessageWithLatency(message, MessageType.DIGEST, config.signingAlgo);
                String signature = signingResult.getSignature();
                long latency = signingResult.getLatencyMs();
                System.out.println("✅ 签名完成 (长度: " + signature.length() + " 字符)");
                System.out.println("⏱️ KMS 签名延迟: " + latency + " ms");

                // 验签 - 需要根据不同的哈希算法调整验证参数
                System.out.println("\n[3] 端侧验签...");
                boolean isValid = verificationService.verifySignatureWithAlgorithm(message, signature, config.hashAlgo);

                if (isValid) {
                    System.out.println("✅ 验证成功!");
                    successCount++;
                    
                    // 统计延迟信息
                    totalLatency += latency;
                    maxLatency = Math.max(maxLatency, latency);
                    minLatency = Math.min(minLatency, latency);
                } else {
                    System.out.println("❌ 验证失败!");
                }

            } catch (Exception e) {
                System.err.println("❌ 测试出错: " + e.getMessage());
                e.printStackTrace();
            }
        }

        // 总结
        System.out.println("\n" + "=".repeat(60));
        System.out.println("测试总结");
        System.out.println("=".repeat(60));
        System.out.println("总测试数: " + totalCount);
        System.out.println("成功: " + successCount);
        System.out.println("失败: " + (totalCount - successCount));
        
        // 显示延迟统计信息
        if (successCount > 0) {
            long avgLatency = totalLatency / successCount;
            System.out.println("\n📊 KMS 签名延迟统计:");
            System.out.println("平均延迟: " + avgLatency + " ms");
            System.out.println("最小延迟: " + minLatency + " ms");
            System.out.println("最大延迟: " + maxLatency + " ms");
            System.out.println("总延迟: " + totalLatency + " ms");
        }
        
        if (successCount == totalCount) {
            System.out.println("\n🎉 所有测试通过！");
        }

        } catch (Exception e) {
            logger.error("程序执行出错", e);
            System.err.println("\n❌ 程序执行出错: " + e.getMessage());
            e.printStackTrace();
        }
    }

}