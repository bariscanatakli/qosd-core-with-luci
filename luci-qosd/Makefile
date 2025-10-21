# SPDX-License-Identifier: MIT
include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-qosd
PKG_VERSION:=0.5
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=Barış Can Ataklı <bariscan.atakli@hotmail.com>

LUCI_TITLE:=LuCI QoS Dashboard for QoSD
LUCI_DEPENDS:=+luci-base +qosd
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

define Package/$(PKG_NAME)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=$(LUCI_TITLE)
  DEPENDS:=$(LUCI_DEPENDS)
endef

# call BuildPackage - OpenWrt build rules
$(eval $(call BuildPackage,$(PKG_NAME)))
