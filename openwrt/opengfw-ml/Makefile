# SPDX-License-Identifier: LicenseRef-MITNC-1.0

include $(TOPDIR)/rules.mk

PKG_NAME:=opengfw-ml
PKG_VERSION:=0.8.0
PKG_RELEASE:=1

PKG_LICENSE:=LicenseRef-MITNC-1.0
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Codfish789 <codfish@codfish.top>

PKG_SOURCE_DIR:=$(CURDIR)/../../ml/sidecar

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/opengfw-ml
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Firewall
  TITLE:=OpenGFW C++20 ML Encrypted Traffic Recognition Sidecar
  URL:=https://github.com/Codfish789/OpenGFW-for-OpenWrt
  DEPENDS:=@(aarch64||x86_64) +libstdcpp +libpthread +opengfw \
    +OPENGFW_ML_LIGHTGBM:liblightgbm \
    +OPENGFW_ML_ONNXRUNTIME:libonnxruntime
endef

define Package/opengfw-ml/description
  Decoupled C++20 machine-learning encrypted traffic recognition sidecar for OpenGFW.
  Designed for Qualcomm IPQ9570 (Quad Cortex-A73, 2 GB RAM, 8 GB ROM) and above.
  Activates cryptographically verified (.ogml2 Ed25519 + SHA-256) M1 LightGBM + M2 ONNX INT8
  models and runs pinned to CPU cores 2-3 with Fail-Open Unix Domain Socket IPC so opengfwd
  packet forwarding on cores 0-1 is never stalled.
endef

define Package/opengfw-ml/config
  if PACKAGE_opengfw-ml
    config OPENGFW_ML_LIGHTGBM
      bool "Link native LightGBM C API for M1 GBDT fast-path (recommended)"
      default y
      help
        Links lib_lightgbm so opengfw-ml executes trained m1_tcp.lgb and m1_udp.lgb
        models natively instead of degrading to the built-in heuristic scorer.

    config OPENGFW_ML_ONNXRUNTIME
      bool "Link native ONNX Runtime (XNNPACK / NEON) for M2 INT8 neural escalation"
      default y
      help
        Links libonnxruntime so opengfw-ml executes quantized multimodal_int8.onnx
        on ambiguous gray-zone windows (ARMv8.0-A NEON).
  endif
endef

CMAKE_OPTIONS += \
	-DCMAKE_BUILD_TYPE=Release \
	-DUSE_LIGHTGBM=$(if $(CONFIG_OPENGFW_ML_LIGHTGBM),ON,OFF) \
	-DUSE_ONNXRUNTIME=$(if $(CONFIG_OPENGFW_ML_ONNXRUNTIME),ON,OFF)

define Package/opengfw-ml/conffiles
/etc/opengfw/models/opengfw_model.ogml2
/etc/opengfw/models/opengfw_ml_pub.pem
endef

define Package/opengfw-ml/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/opengfw-ml $(1)/usr/bin/opengfw-ml
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/opengfw-ml.init $(1)/etc/init.d/opengfw-ml
	$(INSTALL_DIR) $(1)/etc/opengfw/models
endef

$(eval $(call BuildPackage,opengfw-ml))
