# frozen_string_literal: true

require 'json'

module PicoRuby
  module Postmortem
    module FaultDecoder
      module Report
        class JSONReporter
          def initialize(options:, crash_log:, elf_image:, frames:, decoded_faults:, diagnosis:)
            @options = options
            @crash_log = crash_log
            @elf_image = elf_image
            @frames = frames
            @decoded_faults = decoded_faults
            @diagnosis = diagnosis
          end

          def render
            JSON.pretty_generate(payload)
          end

          private

          def payload
            {
              schema_version: 'picoruby_fault_decode_result/v1',
              input: {
                elf: display_path(@options.elf),
                log: display_path(@options.log),
                redacted: redacted?
              },
              build: {
                board: @crash_log.board,
                chip: @crash_log.chip,
                vm: @crash_log.vm,
                git_sha: @crash_log.build_git,
                build_id: @crash_log.build_id,
                elf_build_id: @elf_image.build_id
              }.compact,
              fault: {
                kind: @crash_log.kind,
                core: @crash_log.core,
                uptime_ms: @crash_log.uptime_ms
              }.compact,
              registers: registers_hash,
              fault_registers: fault_registers_hash,
              symbols: symbols_hash,
              c_backtrace: @frames.map { |frame| frame_hash(frame) },
              ruby_snapshot: ruby_snapshot_hash,
              memory: memory_hash,
              diagnosis: @diagnosis.each_with_index.map { |item, index| diagnosis_hash(item, index + 1) },
              warnings: all_warnings,
              privacy_warning: privacy_warning
            }
          end

          def registers_hash
            return {} unless @crash_log.registers

            @crash_log.registers.members.each_with_object({}) do |key, hash|
              value = @crash_log.registers.public_send(key)
              next if value.nil?

              hash[key] = value.is_a?(Integer) ? display_hex(value) : value
            end
          end

          def fault_registers_hash
            raw = (@crash_log.fault_registers || {}).transform_values { |value| display_hex(value) }
            raw.merge(decoded: @decoded_faults.map { |bit| { name: bit.name, message: bit.message } })
          end

          def symbols_hash
            {
              pc: symbol_hash(frame_for('stacked_pc')),
              lr: symbol_hash(frame_for('stacked_lr'))
            }.compact
          end

          def symbol_hash(frame)
            return nil unless frame

            {
              original_address: display_hex(frame.original_address),
              address: display_hex(frame.address),
              function: frame.location&.function,
              file: display_source_file(frame.location&.file),
              line: frame.location&.line,
              confidence: frame.confidence,
              source: frame.source,
              note: frame.note
            }.compact
          end

          def frame_hash(frame)
            symbol_hash(frame).merge(
              stack_offset: frame.stack_offset,
              source: frame.source
            ).compact
          end

          def ruby_snapshot_hash
            snapshot = @crash_log.ruby_snapshot
            return { available: false } unless snapshot&.available?

            {
              available: true,
              file: display_source_file(snapshot.file),
              line: snapshot.line,
              method: snapshot.method,
              irep: display_pointer(snapshot.irep),
              pc: snapshot.pc,
              callinfo: display_pointer(snapshot.callinfo),
              vm_state: snapshot.vm_state
            }.compact
          end

          def memory_hash
            memory = @crash_log.memory_snapshot
            return { available: false } unless memory&.available?

            {
              available: true,
              heap_total: memory.heap_total,
              heap_free: memory.heap_free,
              heap_min_free: memory.heap_min_free,
              largest_free: memory.largest_free,
              fragmentation: memory.fragmentation,
              gc_count: memory.gc_count,
              last_gc_ms: memory.last_gc_ms,
              alloc_fail_count: memory.alloc_fail_count
            }.compact
          end

          def diagnosis_hash(item, rank)
            {
              rank: rank,
              confidence: item.confidence,
              category: item.category,
              message: item.message,
              evidence: item.evidence.map { |value| display_evidence(value) },
              next_action: item.next_action
            }
          end

          def display_pointer(value)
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

          def display_evidence(value)
            return value unless redacted?

            value.to_s
                 .gsub(/\b([a-z_]+)=0x[0-9a-fA-F]+\b/, '\1=[redacted]')
                 .gsub(/\b0x[0-9a-fA-F]{4,16}\b/, '[redacted]')
          end

          def redacted?
            @options.redact
          end

          def privacy_warning
            return 'Sensitive paths, addresses, registers, and pointers were redacted.' if redacted?

            'Raw stack dumps may contain secrets; JSON output intentionally omits raw stack words.'
          end
        end
      end
    end
  end
end
