# frozen_string_literal: true

require_relative 'test_helper'

class SymbolizerAndStackScannerTest < Minitest::Test
  def setup
    @tmpdir = Dir.mktmpdir
    create_fake_toolchain(@tmpdir)
    @elf = fake_elf(@tmpdir)
    @toolchain = PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(prefix: 'arm-none-eabi-', env_path: @tmpdir)
    @image = PicoRuby::Postmortem::FaultDecoder::ElfImage.new(@elf, toolchain: @toolchain).load
    @symbolizer = PicoRuby::Postmortem::FaultDecoder::Symbolizer.new(elf_image: @image, toolchain: @toolchain)
  end

  def teardown
    FileUtils.remove_entry(@tmpdir) if @tmpdir && File.directory?(@tmpdir)
  end

  def test_symbolizes_pc
    frame = @symbolizer.resolve(0x10000022, source: 'stacked_pc', confidence: 'high')

    assert_equal 'leaf', frame.location.function
    assert_equal 1, frame.location.line
  end

  def test_return_address_uses_call_site_adjustment
    frame = @symbolizer.resolve_return_address(0x10000045, source: 'stacked_lr', confidence: 'medium')

    assert_equal 0x10000042, frame.address
    assert_equal 'middle', frame.location.function
    assert_includes frame.note, 'call-site approx'
  end

  def test_stack_scanner_filters_thumb_executable_candidates
    stack = PicoRuby::Postmortem::FaultDecoder::StackDump.new(
      base: 0x20041e28,
      words: [0x2000abcd, 0x10000069, 0x10000089, 0x40000001]
    )
    existing = [@symbolizer.resolve(0x10000022, source: 'stacked_pc', confidence: 'high')]
    scanner = PicoRuby::Postmortem::FaultDecoder::StackScanner.new(elf_image: @image, symbolizer: @symbolizer)
    frames = scanner.scan(stack, existing_frames: existing, max_frames: 8)

    assert_equal 2, frames.length
    assert_equal 'top', frames.first.location.function
    assert_equal 'stack_scan+0x04', frames.first.source
    assert_equal 'medium', frames.first.confidence
  end
end
