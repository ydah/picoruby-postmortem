# frozen_string_literal: true

require_relative 'test_helper'

class FaultRegistersAndDiagnoserTest < Minitest::Test
  def test_decodes_cfsr_bits
    bits = PicoRuby::Postmortem::FaultDecoder::FaultRegisters.decode(cfsr: (1 << 19) | (1 << 24) | (1 << 9) | (1 << 15))
    names = bits.map(&:name)

    assert_includes names, 'UFSR.NOCP'
    assert_includes names, 'UFSR.UNALIGNED'
    assert_includes names, 'BFSR.PRECISERR'
    assert_includes names, 'BFSR.BFARVALID'
  end

  def test_rp2040_minimal_log_decodes_to_empty_bits
    assert_empty PicoRuby::Postmortem::FaultDecoder::FaultRegisters.decode({})
  end

  def test_diagnoser_reports_nocp_and_memory_pressure
    Dir.mktmpdir do |dir|
      create_fake_toolchain(dir)
      toolchain = PicoRuby::Postmortem::FaultDecoder::Toolchain.detect(prefix: 'arm-none-eabi-', env_path: dir)
      image = PicoRuby::Postmortem::FaultDecoder::ElfImage.new(fake_elf(dir), toolchain: toolchain).load
      crash = PicoRuby::Postmortem::FaultDecoder::CrashLogParser.new.parse(File.read(fixture_path('logs',
                                                                                                  'structured_full.log')))
      symbolizer = PicoRuby::Postmortem::FaultDecoder::Symbolizer.new(elf_image: image, toolchain: toolchain)
      frames = [
        symbolizer.resolve(0x10000022, source: 'stacked_pc', confidence: 'high'),
        symbolizer.resolve_return_address(0x10000045, source: 'stacked_lr', confidence: 'medium')
      ]
      decoded = PicoRuby::Postmortem::FaultDecoder::FaultRegisters.decode(crash.fault_registers)
      diagnosis = PicoRuby::Postmortem::FaultDecoder::Diagnoser.new(
        crash_log: crash,
        elf_image: image,
        frames: frames,
        decoded_faults: decoded
      ).diagnose

      categories = diagnosis.map(&:category)
      assert_includes categories, 'cpu_feature_or_build_flags'
      assert_includes categories, 'low_heap'
      assert(diagnosis.all? { |item| !item.next_action.empty? })
    end
  end

  def test_diagnoser_reports_pc_outside_executable
    crash = PicoRuby::Postmortem::FaultDecoder::CrashLog.new(
      kind: 'HardFault',
      registers: PicoRuby::Postmortem::FaultDecoder::Registers.new(pc: 0x40000000, xpsr: 0x21000000),
      fault_registers: {},
      stack_dump: PicoRuby::Postmortem::FaultDecoder::StackDump.new(words: []),
      ruby_snapshot: PicoRuby::Postmortem::FaultDecoder::RubySnapshot.new,
      memory_snapshot: PicoRuby::Postmortem::FaultDecoder::MemorySnapshot.new,
      raw_warnings: [],
      extra: {}
    )
    fake_image = Object.new
    def fake_image.executable_address?(_address) = false

    diagnosis = PicoRuby::Postmortem::FaultDecoder::Diagnoser.new(
      crash_log: crash,
      elf_image: fake_image,
      frames: [],
      decoded_faults: []
    ).diagnose

    assert_includes diagnosis.map(&:category), 'pc_outside_executable'
  end
end
