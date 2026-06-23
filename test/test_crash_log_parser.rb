# frozen_string_literal: true

require_relative 'test_helper'

class CrashLogParserTest < Minitest::Test
  def parse_fixture(name, strict: false)
    text = File.read(fixture_path('logs', name))
    PicoRuby::Postmortem::FaultDecoder::CrashLogParser.new(strict: strict).parse(text)
  end

  def test_structured_full_log
    log = parse_fixture('structured_full.log')

    assert_equal 'HardFault', log.kind
    assert_equal 'pico2_w', log.board
    assert_equal 'abcdef1234', log.build_id
    assert_equal 0x10000022, log.registers.pc
    assert_equal 0x10000045, log.registers.lr
    assert_equal 12, log.stack_dump.words.length
    assert_equal '/home/app.rb', log.ruby_snapshot.file
    assert_equal 'Sensor#read', log.ruby_snapshot.method
    assert_equal 'medium', log.memory_snapshot.fragmentation
    assert_equal 'kept', log.extra[:unknown_key]
  end

  def test_legacy_log_extracts_pc_lr_sp
    log = parse_fixture('legacy_pc_lr_only.log')

    assert_equal 'loose', log.source
    assert_equal 0x10000022, log.registers.pc
    assert_equal 0x10000045, log.registers.lr
    assert_equal 0x20041e28, log.registers.sp
    assert_includes log.raw_warnings.first, 'structured crash block not found'
  end

  def test_crc_mismatch_is_warning
    log = parse_fixture('corrupt_crc.log')

    assert(log.raw_warnings.any? { |warning| warning.include?('CRC32 mismatch') })
  end

  def test_missing_pc_is_partial_when_not_strict
    log = parse_fixture('missing_pc.log')

    assert_nil log.registers.pc
    assert_equal 0x10000045, log.registers.lr
    assert_includes log.raw_warnings, 'PC is missing from crash log'
  end

  def test_missing_pc_is_error_when_strict
    assert_raises(PicoRuby::Postmortem::FaultDecoder::CrashLogParser::ParseError) do
      parse_fixture('missing_pc.log', strict: true)
    end
  end
end
