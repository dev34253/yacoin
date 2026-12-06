package=fontconfig
$(package)_version=2.18.4
$(package)_download_path=https://gitlab.freedesktop.org/api/v4/projects/890/packages/generic/fontconfig/$($(package)_version)
$(package)_file_name=$(package)-$($(package)_version).tar.xz
$(package)_sha256_hash=95013637eff5f81d4871dd16cd098c273264c16d0f9f0b27cc43b81b2794bee3
$(package)_dependencies=freetype expat

define $(package)_set_vars
  $(package)_config_opts=--disable-docs --disable-static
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
