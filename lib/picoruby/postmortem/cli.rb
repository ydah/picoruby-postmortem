# frozen_string_literal: true

require 'optparse'
require_relative 'fault_decoder'

module PicoRuby
  module Postmortem
    module FaultDecoder
      CLIOptions = Struct.new(
        :elf,
        :log,
        :format,
        :source_root,
        :toolchain_prefix,
        :addr2line,
        :nm,
        :objdump,
        :readelf,
        :map,
        :max_stack_words,
        :max_frames,
        :stack_scan,
        :ruby_source_map,
        :strict,
        :redact,
        :verbose,
        keyword_init: true
      )

      class CLI
        def self.run(argv, out: $stdout, err: $stderr)
          new(out: out, err: err).run(argv)
        end

        def initialize(out:, err:)
          @out = out
          @err = err
        end

        def run(argv)
          options = parse(argv)
          decode(options)
          0
        rescue CLIError => e
          @err.puts(e.message)
          e.exit_code
        rescue OptionParser::ParseError => e
          @err.puts(e.message)
          @err.puts
          @err.puts(parser_banner)
          1
        rescue StandardError => e
          @err.puts("internal error: #{e.class}: #{e.message}")
          @err.puts(e.backtrace.join("\n")) if ENV['PICORUBY_POSTMORTEM_DEBUG']
          10
        end

        private

        def decode(options)
          validate_input_files(options)

          parser = CrashLogParser.new(strict: options.strict, max_stack_words: options.max_stack_words)
          crash_log = parser.parse(File.read(options.log))
          apply_ruby_source_map!(crash_log, options)

          toolchain = Toolchain.detect(
            explicit: {
              addr2line: options.addr2line,
              nm: options.nm,
              objdump: options.objdump,
              readelf: options.readelf
            },
            prefix: options.toolchain_prefix
          )
          @err.puts(toolchain.describe) if options.verbose

          elf = ElfImage.new(options.elf, toolchain: toolchain, map_path: options.map)
          elf.load

          check_identity_match!(crash_log, elf)

          symbolizer = Symbolizer.new(elf_image: elf, toolchain: toolchain)
          frames = build_frames(crash_log, elf, symbolizer, options)
          decoded_faults = FaultRegisters.decode(crash_log.fault_registers)
          diagnosis = Diagnoser.new(
            crash_log: crash_log,
            elf_image: elf,
            frames: frames,
            decoded_faults: decoded_faults
          ).diagnose

          report_context = {
            options: options,
            crash_log: crash_log,
            elf_image: elf,
            frames: frames,
            decoded_faults: decoded_faults,
            diagnosis: diagnosis
          }

          rendered = case options.format
                     when 'text'
                       Report::TextReporter.new(**report_context).render
                     when 'json'
                       Report::JSONReporter.new(**report_context).render
                     when 'markdown'
                       Report::MarkdownReporter.new(**report_context).render
                     else
                       raise CLIError.new("unsupported format: #{options.format}", 1)
                     end
          @out.puts(rendered)
        rescue CrashLogParser::ParseError => e
          raise CLIError.new("could not parse crash log: #{e.message}", 4)
        rescue Toolchain::MissingTools => e
          raise CLIError.new(e.message, 3)
        end

        def parse(argv)
          args = argv.dup
          command = args.shift
          command = 'decode' if command.nil? && args.empty?
          raise OptionParser::ParseError, 'expected subcommand: decode' unless command == 'decode'

          options = CLIOptions.new(
            format: 'text',
            source_root: Dir.pwd,
            max_stack_words: 256,
            max_frames: 16,
            stack_scan: true,
            strict: false,
            redact: false,
            verbose: false
          )

          parser = OptionParser.new do |opts|
            opts.banner = parser_banner
            opts.on('--elf PATH', 'debug build ELF') { |value| options.elf = value }
            opts.on('--log PATH', 'serial crash log') { |value| options.log = value }
            opts.on('--format FORMAT', %w[text json markdown], 'text, json, or markdown') do |value|
              options.format = value
            end
            opts.on('--source-root PATH', 'base for relative source paths') { |value| options.source_root = value }
            opts.on('--toolchain-prefix PREFIX', 'tool prefix such as arm-none-eabi-') do |value|
              options.toolchain_prefix = value
            end
            opts.on('--addr2line PATH', 'addr2line executable') { |value| options.addr2line = value }
            opts.on('--nm PATH', 'nm executable') { |value| options.nm = value }
            opts.on('--objdump PATH', 'objdump executable') { |value| options.objdump = value }
            opts.on('--readelf PATH', 'readelf executable') { |value| options.readelf = value }
            opts.on('--map PATH', 'linker map path') { |value| options.map = value }
            opts.on('--max-stack-words N', Integer, 'stack dump words to parse') do |value|
              options.max_stack_words = value
            end
            opts.on('--max-frames N', Integer, 'maximum backtrace candidates') { |value| options.max_frames = value }
            opts.on('--no-stack-scan', 'disable raw stack scanning') { options.stack_scan = false }
            opts.on('--ruby-source-map PATH', 'Ruby source map JSON') { |value| options.ruby_source_map = value }
            opts.on('--strict', 'treat parser warnings as errors') { options.strict = true }
            opts.on('--redact', 'hide raw stack/register details from shareable output') { options.redact = true }
            opts.on('--verbose', 'print toolchain details to stderr') { options.verbose = true }
            opts.on('-h', '--help', 'show help') do
              @out.puts(opts)
              raise CLIError.new('', 0)
            end
          end
          parser.parse!(args)
          raise OptionParser::ParseError, '--elf is required' if options.elf.nil?
          raise OptionParser::ParseError, '--log is required' if options.log.nil?

          options
        end

        def parser_banner
          'Usage: picoruby-postmortem decode --elf R2P2.elf --log crash.log [options]'
        end

        def validate_input_files(options)
          unless File.file?(options.elf) && File.readable?(options.elf)
            raise CLIError.new("ELF is not readable: #{options.elf}",
                               2)
          end
          unless File.file?(options.log) && File.readable?(options.log)
            raise CLIError.new("log is not readable: #{options.log}",
                               2)
          end

          validate_optional_file(options.map, 'map')
          validate_optional_file(options.ruby_source_map, 'Ruby source map')
        end

        def validate_optional_file(path, label)
          return if path.nil?
          return if File.file?(path) && File.readable?(path)

          raise CLIError.new("#{label} is not readable: #{path}", 2)
        end

        def apply_ruby_source_map!(crash_log, options)
          return unless options.ruby_source_map

          RubySourceMap.load(options.ruby_source_map).apply(crash_log)
        end

        def check_identity_match!(crash_log, elf)
          check_build_id_match!(crash_log, elf)
          check_git_match!(crash_log, elf)
          warn_identity_mismatch!(crash_log, 'board', crash_log.board, elf.board)
          warn_identity_mismatch!(crash_log, 'vm', crash_log.vm, elf.vm)
        end

        def check_build_id_match!(crash_log, elf)
          log_build_id = crash_log.build_id.to_s
          return if log_build_id.empty? || log_build_id == 'unknown' || elf.build_id.to_s.empty?
          return if log_build_id.casecmp?(elf.build_id.to_s)

          raise CLIError.new(
            "ELF build-id mismatch: log=#{log_build_id} elf=#{elf.build_id}",
            5
          )
        end

        def check_git_match!(crash_log, elf)
          log_git = crash_log.build_git.to_s
          return if log_git.empty? || log_git == 'unknown'

          if elf.build_git.to_s.empty?
            crash_log.raw_warnings << 'ELF build_git not found; could not verify firmware git revision'
            return
          end
          return if log_git.casecmp?(elf.build_git.to_s)

          raise CLIError.new(
            "ELF build_git mismatch: log=#{log_git} elf=#{elf.build_git}",
            5
          )
        end

        def warn_identity_mismatch!(crash_log, label, log_value, elf_value)
          return if log_value.to_s.empty? || log_value == 'unknown' || elf_value.to_s.empty?
          return if log_value == elf_value

          crash_log.raw_warnings << "ELF #{label} mismatch: log=#{log_value} elf=#{elf_value}"
        end

        def build_frames(crash_log, elf, symbolizer, options)
          frames = []
          registers = crash_log.registers

          if registers&.pc
            pc_address = FaultDecoder.normalize_code_address(registers.pc)
            frames << symbolizer.resolve(
              pc_address,
              original_address: registers.pc,
              source: 'stacked_pc',
              confidence: 'high'
            )
          end

          if registers&.lr
            frames << symbolizer.resolve_return_address(
              registers.lr,
              source: 'stacked_lr',
              confidence: 'medium'
            )
          end

          if options.stack_scan && crash_log.stack_dump && !crash_log.stack_dump.empty?
            scanner = StackScanner.new(elf_image: elf, symbolizer: symbolizer)
            frames.concat(scanner.scan(
                            crash_log.stack_dump,
                            existing_frames: frames,
                            max_frames: options.max_frames
                          ))
          end

          frames.first(options.max_frames)
        end
      end
    end
  end
end
