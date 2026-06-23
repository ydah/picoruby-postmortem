# frozen_string_literal: true

require_relative 'version'

module PicoRuby
  module Postmortem
    module FaultDecoder
      HEX_REGISTER_KEYS = %i[
        r0 r1 r2 r3 r12 lr pc xpsr msp psp sp exc_return
      ].freeze

      FAULT_REGISTER_KEYS = %i[hfsr cfsr mmfar bfar shcsr].freeze

      CrashLog = Struct.new(
        :kind,
        :board,
        :chip,
        :vm,
        :core,
        :build_git,
        :build_id,
        :uptime_ms,
        :registers,
        :fault_registers,
        :stack_dump,
        :ruby_snapshot,
        :memory_snapshot,
        :raw_warnings,
        :extra,
        :crc32,
        :source,
        keyword_init: true
      )

      Registers = Struct.new(
        :r0,
        :r1,
        :r2,
        :r3,
        :r12,
        :lr,
        :pc,
        :xpsr,
        :msp,
        :psp,
        :sp,
        :exc_return,
        :active_sp,
        keyword_init: true
      )

      StackDump = Struct.new(:base, :words, keyword_init: true) do
        def empty?
          words.nil? || words.empty?
        end

        def each_word
          return enum_for(:each_word) unless block_given?

          Array(words).each_with_index do |word, index|
            yield word, index * 4
          end
        end
      end

      RubySnapshot = Struct.new(
        :file,
        :line,
        :method,
        :irep,
        :pc,
        :callinfo,
        :vm_state,
        keyword_init: true
      ) do
        def available?
          !file.to_s.empty? || !line.nil? || !method.to_s.empty?
        end
      end

      MemorySnapshot = Struct.new(
        :heap_total,
        :heap_free,
        :heap_min_free,
        :largest_free,
        :gc_count,
        :last_gc_ms,
        :alloc_fail_count,
        keyword_init: true
      ) do
        def available?
          [heap_total, heap_free, heap_min_free, largest_free, gc_count, last_gc_ms, alloc_fail_count].any?
        end

        def fragmentation
          return 'unknown' if heap_free.to_i <= 0 || largest_free.to_i <= 0

          ratio = largest_free.to_f / heap_free
          return 'high' if ratio < 0.20
          return 'medium' if ratio < 0.50

          'low'
        end

        def low_heap?
          heap_total.to_i.positive? && heap_free.to_f / heap_total < 0.10
        end

        def recent_gc?(uptime_ms)
          return false if uptime_ms.nil? || last_gc_ms.nil?

          delta = uptime_ms.to_i - last_gc_ms.to_i
          delta >= 0 && delta < 1_000
        end
      end

      Section = Struct.new(:name, :vma, :size, :flags, keyword_init: true) do
        def end_address
          vma + size
        end

        def include?(address)
          address >= vma && address < end_address
        end

        def executable?
          name == '.text' ||
            name == '.ram_text' ||
            name.start_with?('.time_critical') ||
            flags.to_s.include?('X') ||
            flags.to_s.include?('AX')
        end
      end

      Symbol = Struct.new(:address, :type, :name, :size, keyword_init: true) do
        def text?
          %w[T t W w].include?(type.to_s)
        end
      end

      SourceLocation = Struct.new(:function, :file, :line, :inlines, keyword_init: true) do
        def resolved?
          resolved_function? || resolved_line?
        end

        def resolved_function?
          !function.to_s.empty? && function != '??'
        end

        def resolved_line?
          !file.to_s.empty? && file != '??' && line.to_i.positive?
        end
      end

      ResolvedAddress = Struct.new(
        :original_address,
        :address,
        :location,
        :source,
        :confidence,
        :note,
        :stack_offset,
        keyword_init: true
      )

      Diagnosis = Struct.new(
        :category,
        :confidence,
        :message,
        :evidence,
        :next_action,
        keyword_init: true
      )

      DecodedFaultBit = Struct.new(:name, :message, :register, :bit, keyword_init: true)

      Error = Class.new(StandardError)

      CLIError = Class.new(Error) do
        attr_reader :exit_code

        def initialize(message, exit_code)
          super(message)
          @exit_code = exit_code
        end
      end

      def self.parse_int(value)
        return nil if value.nil?
        return value if value.is_a?(Integer)

        text = value.to_s.strip
        return nil if text.empty? || text == 'unknown'

        case text
        when /\A0x[0-9a-fA-F]+\z/
          text.to_i(16)
        when /\A[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*\z/
          text.to_i(16)
        when /\A[0-9a-fA-F]{8,16}\z/
          text.to_i(16)
        when /\A[-+]?\d+\z/
          text.to_i
        end
      end

      def self.hex(value, width: 8)
        parsed = parse_int(value)
        return nil if parsed.nil?

        "0x%0#{width}x" % parsed
      end

      def self.normalize_code_address(address)
        parse_int(address).to_i & ~1
      end

      def self.candidate_call_site_addresses(lr)
        base = normalize_code_address(lr)
        [base - 2, base - 4, base].select(&:positive?)
      end

      def self.relative_path(path, source_root)
        return path if path.nil? || path.empty? || path == '??'

        root = File.expand_path(source_root || Dir.pwd)
        expanded = File.expand_path(path)
        expanded.start_with?(root + File::SEPARATOR) ? expanded[(root.length + 1)..] : path
      rescue ArgumentError
        path
      end
    end
  end
end

require_relative 'crash_log_parser'
require_relative 'toolchain'
require_relative 'linker_map'
require_relative 'ruby_source_map'
require_relative 'elf_image'
require_relative 'symbolizer'
require_relative 'stack_scanner'
require_relative 'fault_registers'
require_relative 'diagnoser'
require_relative 'report/text_reporter'
require_relative 'report/json_reporter'
require_relative 'report/markdown_reporter'
