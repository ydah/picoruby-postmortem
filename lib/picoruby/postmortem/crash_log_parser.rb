# frozen_string_literal: true

require 'zlib'

module PicoRuby
  module Postmortem
    module FaultDecoder
      class CrashLogParser
        START_MARKER = '---PICORUBY-FAULT-V1-START---'
        END_MARKER = '---PICORUBY-FAULT-V1-END---'

        ParseError = Class.new(Error)

        KEY_VALUE = /([A-Za-z_][A-Za-z0-9_\[\]]*)=([^\s]+)/
        LOOSE_REGISTER = /\b(r(?:1[0-2]|[0-3])|r12|pc|lr|sp|msp|psp|xpsr|exc_return|hfsr|cfsr|mmfar|bfar|shcsr)\b\s*[:=]?\s*(0x)?([0-9a-fA-F]{1,16})\b/i

        def initialize(strict: false, max_stack_words: 256)
          @strict = strict
          @max_stack_words = max_stack_words
        end

        def parse(text)
          block = extract_last_structured_block(text)
          crash_log = block ? parse_structured(block) : parse_loose(text)
          validate!(crash_log)
          crash_log
        end

        private

        def extract_last_structured_block(text)
          matches = text.scan(/#{Regexp.escape(START_MARKER)}\n?(.*?)\n?#{Regexp.escape(END_MARKER)}/m)
          matches.last&.first
        end

        def parse_structured(block)
          known = {}
          registers = {}
          fault_registers = {}
          ruby = {}
          memory = {}
          stack_words = {}
          extra = {}
          warnings = []
          crc32 = nil

          block.each_line do |line|
            line.scan(KEY_VALUE) do |key, value|
              normalized_key = key.downcase
              case normalized_key
              when /\Astack\[(\d+)\]\z/
                stack_words[Regexp.last_match(1).to_i] = parse_required_int(value, "stack word #{key}", warnings)
              when 'kind', 'board', 'chip', 'vm', 'build_git', 'build_id', 'active_sp'
                known[normalized_key.to_sym] = value
              when 'core', 'uptime_ms', 'stack_base', 'stack_words'
                known[normalized_key.to_sym] = parse_required_int(value, normalized_key, warnings)
              when 'crc32'
                crc32 = parse_required_int(value, normalized_key, warnings)
              when *HEX_REGISTER_KEYS.map(&:to_s)
                registers[normalized_key.to_sym] = parse_required_int(value, normalized_key, warnings)
              when *FAULT_REGISTER_KEYS.map(&:to_s)
                fault_registers[normalized_key.to_sym] = parse_required_int(value, normalized_key, warnings)
              when 'ruby_file', 'ruby_line', 'ruby_method', 'ruby_irep', 'ruby_irep_id',
                   'ruby_pc', 'ruby_pc_index', 'ruby_ci', 'ruby_state', 'ruby_vm_state'
                ruby[normalized_key.to_sym] = parse_ruby_value(normalized_key, value, warnings)
              when 'heap_total', 'heap_free', 'heap_min_free', 'largest_free', 'gc_count', 'last_gc_ms', 'alloc_fail_count'
                memory[normalized_key.to_sym] = parse_required_int(value, normalized_key, warnings)
              else
                extra[normalized_key.to_sym] = value
              end
            end
          end

          verify_crc(block, crc32, warnings) if crc32

          words = stack_words.sort_by { |index, _| index }.first(@max_stack_words).map(&:last)
          declared_stack_words = known[:stack_words]
          if declared_stack_words && declared_stack_words != stack_words.length
            warnings << "stack_words=#{declared_stack_words} but parsed #{stack_words.length} stack entries"
          end

          build_crash_log(
            known: known,
            registers: registers,
            fault_registers: fault_registers,
            ruby: ruby,
            memory: memory,
            stack_dump: StackDump.new(base: known[:stack_base], words: words),
            warnings: warnings,
            extra: extra,
            crc32: crc32,
            source: 'structured'
          )
        end

        def parse_loose(text)
          registers = {}
          fault_registers = {}
          warnings = ['structured crash block not found; used loose parser']
          kind = text.match?(/hardfault/i) ? 'HardFault' : 'Fault'
          stack_words = []
          stack_base = nil

          text.each_line do |line|
            line.scan(LOOSE_REGISTER) do |key, prefix, hex|
              value = FaultDecoder.parse_int("#{prefix}#{hex}")
              normalized_key = key.downcase.to_sym
              if FAULT_REGISTER_KEYS.include?(normalized_key)
                fault_registers[normalized_key] = value
              else
                registers[normalized_key] = value
              end
            end

            next unless line.match?(/\bstack\b/i)

            values = line.scan(/(?:0x)?[0-9a-fA-F]{8,16}/).map { |value| FaultDecoder.parse_int(value) }
            next if values.empty?

            if stack_base.nil? && values.first.to_i >= 0x2000_0000 && values.first.to_i < 0x3000_0000
              stack_base = values.shift
            end
            stack_words.concat(values)
          end

          stack_words = stack_words.first(@max_stack_words)
          build_crash_log(
            known: { kind: kind },
            registers: registers,
            fault_registers: fault_registers,
            ruby: {},
            memory: {},
            stack_dump: StackDump.new(base: stack_base || registers[:sp] || registers[:msp] || registers[:psp],
                                      words: stack_words),
            warnings: warnings,
            extra: {},
            crc32: nil,
            source: 'loose'
          )
        end

        def build_crash_log(known:, registers:, fault_registers:, ruby:, memory:, stack_dump:, warnings:, extra:,
                            crc32:, source:)
          CrashLog.new(
            kind: known[:kind] || 'HardFault',
            board: known[:board],
            chip: known[:chip],
            vm: known[:vm],
            core: known[:core],
            build_git: known[:build_git],
            build_id: known[:build_id],
            uptime_ms: known[:uptime_ms],
            registers: Registers.new(
              r0: registers[:r0],
              r1: registers[:r1],
              r2: registers[:r2],
              r3: registers[:r3],
              r12: registers[:r12],
              lr: registers[:lr],
              pc: registers[:pc],
              xpsr: registers[:xpsr],
              msp: registers[:msp],
              psp: registers[:psp],
              sp: registers[:sp] || registers[known[:active_sp].to_s.downcase.to_sym],
              exc_return: registers[:exc_return],
              active_sp: known[:active_sp]
            ),
            fault_registers: fault_registers,
            stack_dump: stack_dump,
            ruby_snapshot: RubySnapshot.new(
              file: ruby[:ruby_file],
              line: ruby[:ruby_line],
              method: ruby[:ruby_method],
              irep: ruby[:ruby_irep] || ruby[:ruby_irep_id],
              pc: ruby[:ruby_pc] || ruby[:ruby_pc_index],
              callinfo: ruby[:ruby_ci],
              vm_state: ruby[:ruby_vm_state] || ruby[:ruby_state]
            ),
            memory_snapshot: MemorySnapshot.new(
              heap_total: memory[:heap_total],
              heap_free: memory[:heap_free],
              heap_min_free: memory[:heap_min_free],
              largest_free: memory[:largest_free],
              gc_count: memory[:gc_count],
              last_gc_ms: memory[:last_gc_ms],
              alloc_fail_count: memory[:alloc_fail_count]
            ),
            raw_warnings: warnings,
            extra: extra,
            crc32: crc32,
            source: source
          )
        end

        def validate!(crash_log)
          registers = crash_log.registers
          has_register_evidence = registers&.pc || registers&.lr || !crash_log.stack_dump.empty?
          raise ParseError, 'no PC/LR/stack evidence found' unless has_register_evidence

          if registers&.pc.nil?
            message = 'PC is missing from crash log'
            raise ParseError, message if @strict

            crash_log.raw_warnings << message
          end

          crc_warning = crash_log.raw_warnings.find { |warning| warning.include?('CRC32 mismatch') }
          raise ParseError, crc_warning if @strict && crc_warning
        end

        def parse_ruby_value(key, value, warnings)
          case key
          when 'ruby_line', 'ruby_pc', 'ruby_pc_index', 'ruby_state', 'ruby_vm_state'
            parse_required_int(value, key, warnings)
          when 'ruby_irep', 'ruby_irep_id', 'ruby_ci'
            FaultDecoder.parse_int(value) || value
          else
            value
          end
        end

        def parse_required_int(value, field, warnings)
          parsed = FaultDecoder.parse_int(value)
          warnings << "could not parse #{field}=#{value.inspect}" if parsed.nil?
          parsed
        end

        def verify_crc(block, expected, warnings)
          payload = block.each_line.reject { |line| line.include?('crc32=') }.join
          actual = Zlib.crc32(payload) & 0xffff_ffff
          return if actual == expected

          warnings << "CRC32 mismatch: expected #{FaultDecoder.hex(expected)} actual #{FaultDecoder.hex(actual)}"
        end
      end
    end
  end
end
