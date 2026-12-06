package=libXext
$(package)_version=1.3.7
$(package)_download_path=https://xorg.freedesktop.org/releases/individual/lib
$(package)_file_name=$(package)-$($(package)_version).tar.xz
$(package)_sha256_hash=6c643c7035cdacf67afd68f25d01b90ef889d546c9fcd7c0adf7c2cf91e3a32d
$(package)_dependencies=xorgproto libX11 libXau

define $(package)_set_vars
  $(package)_config_opts=--disable-static
  $(package)_config_opts+=--disable-specs --without-xmlto --without-fop --without-xsltproc
endef

define $(package)_config_cmds
  $($(package)_autoconf)
endef

define $(package)_build_cmds
  $(MAKE)
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install
endef
