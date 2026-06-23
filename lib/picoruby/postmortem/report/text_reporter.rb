# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      module Report
        class TextReporter
          def initialize(options:, crash_log:, elf_image:, frames:, decoded_faults:, diagnosis:)
            @options = options
            @crash_log = crash_log
            @elf_image = elf_image
            @frames = frames
            @decoded_faults = decoded_faults
            @diagnosis = diagnosis
          end

          def render
            lines = []
            lines << 'PicoRuby Fault Decoder'
            lines << '======================'
            lines << "ELF: #{display_path(@options.elf)}"
            lines << "Log: #{display_path(@options.log)}"
            lines << build_line
            lines << fault_line
            lines << 'Privacy: stack dumps may contain secrets; review logs before sharing.'
            lines << ''
            append_warnings(lines)
            append_registers(lines)
            append_backtrace(lines)
            append_ruby_snapshot(lines)
            append_memory(lines)
            append_diagnosis(lines)
            lines.join("\n")
          end

          private

          def build_line
            fields = {
              'board' => @crash_log.board,
              'chip' => @crash_log.chip,
              'vm' => @crash_log.vm,
              'rev' => @crash_log.build_git,
              'build_id' => @crash_log.build_id
            }.filter_map { |key, value| "#{key}=#{value}" unless value.to_s.empty? }
            return 'Build: unknown' if fields.empty?

            "Build: #{fields.join(' ')}"
          end

          def fault_line
            fields = []
            fields << "core=#{@crash_log.core}" if @crash_log.core
            fields << "uptime_ms=#{@crash_log.uptime_ms}" if @crash_log.uptime_ms
            suffix = fields.empty? ? '' : " #{fields.join(' ')}"
            "Fault: #{@crash_log.kind || 'HardFault'}#{suffix}"
          end

          def append_warnings(lines)
            warnings = all_warnings
            return if warnings.empty?

            lines << 'Warnings'
            lines << '--------'
            warnings.each { |warning| lines << "- #{warning}" }
            lines << ''
          end

          def append_registers(lines)
            lines << 'Registers'
            lines << '---------'
            register_line(lines, 'PC', :pc, frame_for('stacked_pc'))
            register_line(lines, 'LR', :lr, frame_for('stacked_lr'))
            append_simple_register(lines, 'SP',
                                   @crash_log.registers&.sp || @crash_log.registers&.msp || @crash_log.registers&.psp)
            append_xpsr(lines)
            append_fault_registers(lines)
            lines << ''
          end

          def register_line(lines, label, key, frame)
            value = @crash_log.registers&.public_send(key)
            return lines << "#{label}  not available" unless value

            function = format_function(frame)
            suffix = frame&.note ? "  [#{frame.note}]" : ''
            lines << "#{label}  #{display_hex(value)}  #{function}#{suffix}"
            lines << "    #{format_source(frame.location)}" if frame&.location&.resolved_line?
          end

          def append_simple_register(lines, label, value)
            lines << "#{label}  #{value ? display_hex(value) : 'not available'}"
          end

          def append_xpsr(lines)
            xpsr = @crash_log.registers&.xpsr
            return unless xpsr

            if redacted?
              lines << 'xPSR [redacted]'
              return
            end

            t_bit = ((xpsr >> 24) & 1)
            ipsr = xpsr & 0x1ff
            lines << "xPSR #{FaultDecoder.hex(xpsr)}  T=#{t_bit} IPSR=#{ipsr}"
          end

          def append_fault_registers(lines)
            fault_registers = @crash_log.fault_registers || {}
            fault_registers.each do |key, value|
              lines << "#{key.to_s.upcase} #{display_hex(value)}"
            end
            return if @decoded_faults.empty?

            grouped = @decoded_faults.map(&:name).join(', ')
            lines << "Fault bits: #{grouped}"
          end

          def append_backtrace(lines)
            lines << 'C backtrace candidates'
            lines << '----------------------'
            if @frames.empty?
              lines << 'not available'
            else
              @frames.each_with_index do |frame, index|
                source = frame.source
                lines << format('#%-2d %-10s %-36s %-24s confidence=%s source=%s',
                                index,
                                display_hex(frame.address),
                                format_function(frame),
                                format_source(frame.location),
                                frame.confidence,
                                source)
              end
            end
            lines << ''
            lines << 'Note: frames marked source=stack_scan are candidates found in raw stack memory; they may not be the exact call chain.'
            lines << ''
          end

          def append_ruby_snapshot(lines)
            snapshot = @crash_log.ruby_snapshot
            lines << 'Ruby snapshot'
            lines << '-------------'
            if snapshot&.available?
              location = [display_source_file(snapshot.file), snapshot.line].compact.join(':')
              method = snapshot.method.to_s.empty? ? '<unknown>' : snapshot.method
              lines << "#{location} in #{method}"
              details = []
              details << "irep=#{format_pointer(snapshot.irep)}" if snapshot.irep
              details << "pc=#{snapshot.pc}" if snapshot.pc
              details << "callinfo=#{format_pointer(snapshot.callinfo)}" if snapshot.callinfo
              lines << details.join(' ') unless details.empty?
            else
              lines << 'not available. Rebuild with PICORUBY_FAULT_INCLUDE_RUBY_SNAPSHOT=1 to enable Ruby file/line hints.'
            end
            lines << ''
          end

          def append_memory(lines)
            memory = @crash_log.memory_snapshot
            lines << 'Memory / GC snapshot'
            lines << '--------------------'
            if memory&.available?
              fields = %i[heap_total heap_free heap_min_free largest_free gc_count last_gc_ms
                          alloc_fail_count].filter_map do |key|
                value = memory.public_send(key)
                "#{key}=#{value}" unless value.nil?
              end
              fields << "fragmentation=#{memory.fragmentation}"
              lines << fields.join(' ')
            else
              lines << 'not available.'
            end
            lines << ''
          end

          def append_diagnosis(lines)
            lines << 'Likely causes'
            lines << '-------------'
            if @diagnosis.empty?
              lines << '[low] No specific cause matched; inspect PC/LR and stack candidates manually.'
            else
              @diagnosis.each do |item|
                lines << "[#{item.confidence}] #{item.message}"
              end
            end
            lines << ''
            lines << 'Next checks'
            lines << '-----------'
            actions = @diagnosis.flat_map(&:next_action).uniq
            if actions.empty?
              actions = ['Confirm the ELF matches the flashed firmware and collect another log if the crash is intermittent.']
            end
            actions.each_with_index { |action, index| lines << "#{index + 1}. #{action}" }
          end

          def format_function(frame)
            return '??' unless frame&.location

            function = frame.location.function.to_s.empty? ? '??' : frame.location.function
            symbol = @elf_image.nearest_symbol(frame.address)
            offset = @elf_image.symbol_offset(frame.address, symbol)
            return function unless symbol && offset&.positive? && function == symbol.name

            "#{function}+0x#{offset.to_s(16)}"
          end

          def format_source(location)
            return '??:0' unless location&.resolved_line?
            return "[redacted]:#{location.line}" if redacted?

            "#{FaultDecoder.relative_path(location.file, @options.source_root)}:#{location.line}"
          end

          def format_pointer(value)
            return '[redacted]' if redacted?

            value.is_a?(Integer) ? FaultDecoder.hex(value) : value
          end

          def frame_for(source)
            @frames.find { |frame| frame.source == source }
          end

          def all_warnings
            (@crash_log.raw_warnings + @elf_image.warnings).uniq
          end

          def display_path(path)
            redacted? ? '[redacted]' : path
          end

          def display_source_file(path)
            redacted? && !path.to_s.empty? ? '[redacted]' : path
          end

          def display_hex(value)
            redacted? ? '[redacted]' : FaultDecoder.hex(value)
          end

          def redacted?
            @options.redact
          end
        end
      end
    end
  end
end
