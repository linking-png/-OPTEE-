# 定义环境变量
export TA_DEV_KIT_DIR=/path/to/optee_os/out/arm/export-ta_arm64
export TEEC_EXPORT=/path/to/optee_client/out/export
export PATH=$(PATH):/path/to/toolchain/bin

# 定义目标目录
TARGET_DIR = build

# 默认目标
all: ta ca

# 编译 TA
ta:
	$(MAKE) -C ta

# 编译 CA
ca:
	$(MAKE) -C ca

# 清理构建目录
clean:
	$(MAKE) -C ta clean
	$(MAKE) -C ca clean

