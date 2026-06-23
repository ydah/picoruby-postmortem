# frozen_string_literal: true

require_relative 'test_helper'

class ToolchainAndElfTest < Minitest::Test
  def test_detects_prefixed_tools_from_path
    Dir.mktmpdir do |dir|
      create_fake_toolchain(dir)
      toolchain = PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(prefix: 'arm-none-eabi-', env_path: dir)

      assert_equal File.join(dir, 'arm-none-eabi-addr2line'), toolchain[:addr2line]
      assert_equal File.join(dir, 'arm-none-eabi-readelf'), toolchain[:readelf]
    end
  end

  def test_missing_toolchain_reports_all_tools
    error = assert_raises(PicoRuby::Postmortem::FaultDecoder::Toolchain::MissingTools) do
      PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(env_path: Dir.mktmpdir)
    end

    assert_includes error.message, 'addr2line'
    assert_includes error.message, 'readelf'
  end

  def test_elf_image_loads_sections_symbols_and_build_id
    Dir.mktmpdir do |dir|
      create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      toolchain = PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(prefix: 'arm-none-eabi-', env_path: dir)
      image = PicoRuby::Postmortem::FaultDecoder::ElfImage.new(elf, toolchain: toolchain).load

      assert_equal 'abcdef1234', image.build_id
      assert_equal 'abc1234', image.build_git
      assert_equal 'pico2_w', image.board
      assert_equal 'picoruby', image.vm
      assert image.executable_address?(0x10000022)
      refute image.executable_address?(0x40000000)
      assert_equal 'middle', image.nearest_symbol(0x10000045).name
    end
  end

  def test_elf_image_merges_linker_map_symbols
    Dir.mktmpdir do |dir|
      create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      map = File.join(dir, 'R2P2.map')
      File.write(map, <<~MAP)
        .text 0x10000000 0x00000100
                        0x10000090 map_only_function
      MAP
      toolchain = PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(prefix: 'arm-none-eabi-', env_path: dir)
      image = PicoRuby::Postmortem::FaultDecoder::ElfImage.new(elf, toolchain: toolchain, map_path: map).load

      assert_equal 'map_only_function', image.nearest_symbol(0x10000092).name
    end
  end
end
