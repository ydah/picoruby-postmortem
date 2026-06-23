# frozen_string_literal: true

require_relative 'test_helper'

class ReportersAndCLITest < Minitest::Test
  def test_cli_outputs_json_report
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', fixture_path('logs', 'structured_full.log'),
                                                             '--format', 'json',
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 0, status, err.string
      json = JSON.parse(out.string)
      assert_equal %w[schema_version input build fault registers fault_registers symbols c_backtrace ruby_snapshot memory
                      diagnosis warnings privacy_warning],
                   json.keys
      assert_equal 'picoruby_fault_decode_result/v1', json.fetch('schema_version')
      assert_equal 'HardFault', json.fetch('fault').fetch('kind')
      assert_equal 'leaf', json.fetch('symbols').fetch('pc').fetch('function')
      assert_equal true, json.fetch('ruby_snapshot').fetch('available')
      assert(json.fetch('diagnosis').any? { |item| item.fetch('category') == 'cpu_feature_or_build_flags' })
      refute json.key?('raw_stack')
      assert_empty json.fetch('warnings')
    end
  end

  def test_cli_redacts_shareable_json_report
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      log = File.join(dir, 'pc-outside.log')
      File.write(log, File.read(fixture_path('logs', 'structured_full.log')).sub('pc=0x10000022', 'pc=0x40000000'))
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', log,
                                                             '--format', 'json',
                                                             '--redact',
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 0, status, err.string
      json = JSON.parse(out.string)
      assert_equal true, json.fetch('input').fetch('redacted')
      assert_equal '[redacted]', json.fetch('input').fetch('elf')
      assert_equal '[redacted]', json.fetch('registers').fetch('pc')
      assert_equal '[redacted]', json.fetch('symbols').fetch('pc').fetch('address')
      assert_equal '[redacted]', json.fetch('symbols').fetch('pc').fetch('file')
      assert_equal '[redacted]', json.fetch('ruby_snapshot').fetch('file')
      assert(json.fetch('diagnosis').any? do |item|
        item.fetch('category') == 'pc_outside_executable' && item.fetch('evidence').include?('pc=[redacted]')
      end)
      assert_includes json.fetch('privacy_warning'), 'redacted'
      refute_includes out.string, elf
      refute_includes out.string, log
      refute_match(/\b0x40000000\b/, out.string)
    end
  end

  def test_cli_applies_ruby_source_map
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      log = File.join(dir, 'source-map.log')
      source_map = File.join(dir, 'ruby-source-map.json')
      log_text = File.read(fixture_path('logs', 'structured_full.log')).each_line.reject do |line|
        line.start_with?('ruby_file=', 'ruby_line=', 'ruby_method=')
      end.join
      log_text = log_text.sub('ruby_irep=0x20031cc0 ruby_pc=17', 'ruby_irep_id=0x00000017 ruby_pc_index=17')
      File.write(log, log_text)
      File.write(source_map, JSON.pretty_generate(
                               'schema_version' => 'picoruby_ruby_source_map/v1',
                               'build_id' => 'abcdef1234',
                               'ireps' => {
                                 '0x00000017' => {
                                   'file' => '/mapped/app.rb',
                                   'method' => 'Mapped#read',
                                   'pc_to_line' => { '17' => 99 }
                                 }
                               }
                             ))
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', log,
                                                             '--ruby-source-map', source_map,
                                                             '--format', 'json',
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 0, status, err.string
      snapshot = JSON.parse(out.string).fetch('ruby_snapshot')
      assert_equal true, snapshot.fetch('available')
      assert_equal '/mapped/app.rb', snapshot.fetch('file')
      assert_equal 99, snapshot.fetch('line')
      assert_equal 'Mapped#read', snapshot.fetch('method')
    end
  end

  def test_cli_outputs_text_report_for_legacy_log
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', fixture_path('logs', 'legacy_pc_lr_only.log'),
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 0, status, err.string
      assert_includes out.string, 'PicoRuby Fault Decoder'
      assert_includes out.string, 'PC  0x10000022'
      assert_includes out.string, 'Ruby snapshot'
      assert_includes out.string, 'stack_scan'
    end
  end

  def test_cli_returns_build_mismatch_exit_code
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata)
      log = File.join(dir, 'mismatch.log')
      File.write(log, File.read(fixture_path('logs', 'structured_full.log')).sub('abcdef1234', 'deadbeef'))
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', log,
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 5, status
      assert_includes err.string, 'build-id mismatch'
    end
  end

  def test_cli_returns_git_mismatch_exit_code
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata(build_git: 'fffffff'))
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', fixture_path('logs', 'structured_full.log'),
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 5, status
      assert_includes err.string, 'build_git mismatch'
    end
  end

  def test_cli_warns_on_board_mismatch
    Dir.mktmpdir do |dir|
      tools = create_fake_toolchain(dir)
      elf = fake_elf(dir, content: fake_elf_metadata(board: 'other_board'))
      out = StringIO.new
      err = StringIO.new

      status = PicoRuby::Postmortem::FaultDecoder::CLI.run([
                                                             'decode',
                                                             '--elf', elf,
                                                             '--log', fixture_path('logs', 'structured_full.log'),
                                                             '--format', 'json',
                                                             '--addr2line', tools[:addr2line],
                                                             '--nm', tools[:nm],
                                                             '--objdump', tools[:objdump],
                                                             '--readelf', tools[:readelf]
                                                           ], out: out, err: err)

      assert_equal 0, status, err.string
      assert_includes JSON.parse(out.string).fetch('warnings'), 'ELF board mismatch: log=pico2_w elf=other_board'
    end
  end
end
