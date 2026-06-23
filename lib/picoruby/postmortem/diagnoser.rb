# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      class Diagnoser
        RAM_RANGES = [
          (0x2000_0000...0x2008_0000),
          (0x2100_0000...0x2108_0000)
        ].freeze

        CONFIDENCE_ORDER = { 'high' => 0, 'medium' => 1, 'low' => 2 }.freeze

        def initialize(crash_log:, elf_image:, frames:, decoded_faults:)
          @crash_log = crash_log
          @elf_image = elf_image
          @frames = frames
          @decoded_faults = decoded_faults
          @diagnosis = []
        end

        def diagnose
          diagnose_pc
          diagnose_thumb_state
          diagnose_stack
          diagnose_fault_bits
          diagnose_fault_addresses
          diagnose_memory
          diagnose_picogem_gc
          diagnose_irq_reentry
          dedupe(@diagnosis).sort_by { |item| CONFIDENCE_ORDER.fetch(item.confidence, 9) }
        end

        private

        def diagnose_pc
          pc = registers.pc
          return unless pc

          if pc < 0x100
            add(
              'null_function_pointer',
              'high',
              'PC is near zero; likely NULL or corrupted function pointer branch.',
              ["pc=#{FaultDecoder.hex(pc)}"],
              ['Check function pointers, callbacks, and native method tables around the top frame.']
            )
            return
          end

          return if @elf_image.executable_address?(pc)

          add(
            'pc_outside_executable',
            'high',
            'PC is outside executable sections; likely invalid branch target or stack corruption.',
            ["pc=#{FaultDecoder.hex(pc)}"],
            ['Confirm the ELF matches the flashed firmware.',
             'Inspect callback/function pointer writes before the crash.']
          )
        end

        def diagnose_thumb_state
          xpsr = registers.xpsr
          if xpsr && (xpsr & (1 << 24)).zero?
            add(
              'invalid_thumb_state',
              'high',
              'xPSR.T is clear; Thumb state was corrupted.',
              ["xpsr=#{FaultDecoder.hex(xpsr)}"],
              ['Look for function pointer values with bit 0 cleared.',
               'Check stack overwrite near the exception frame.']
            )
          end

          lr = registers.lr
          return unless lr&.positive? && (lr & 1).zero? && !exception_return?(lr)

          add(
            'invalid_thumb_state',
            'medium',
            'LR does not carry the Thumb bit; a return address may be corrupted.',
            ["lr=#{FaultDecoder.hex(lr)}"],
            ['Inspect native calls and callback trampolines that saved LR.']
          )
        end

        def diagnose_stack
          sp = registers.sp || registers.msp || registers.psp
          if sp && !ram_address?(sp)
            add(
              'stack_pointer_invalid',
              'high',
              'SP is outside the expected RP2 RAM ranges; stack overflow or SP corruption is likely.',
              ["sp=#{FaultDecoder.hex(sp)}"],
              ['Check recursion depth and large local arrays.', 'Reduce stack pressure or increase the task/VM stack.']
            )
          end

          if fault_names.any? { |name| %w[BFSR.STKERR BFSR.UNSTKERR MMFSR.MSTKERR MMFSR.MUNSTKERR].include?(name) }
            add(
              'stacking_error',
              'high',
              'Fault status reports an exception stacking/unstacking error.',
              fault_names.grep(/STKERR|UNSTKERR/),
              ['Check for stack overflow and invalid interrupt stack selection.']
            )
          end
        end

        def diagnose_fault_bits
          bit_rules = {
            'UFSR.NOCP' => [
              'cpu_feature_or_build_flags',
              'high',
              'C extension executed an unavailable or disabled coprocessor/FPU instruction.',
              ['Rebuild picogems with the same CPU/FPU flags as R2P2.',
               'Check inline assembly and compiler target flags.']
            ],
            'UFSR.UNALIGNED' => [
              'unaligned_access',
              'medium',
              'CPU reported an unaligned memory access.',
              ['Audit packed structs, DMA buffers, and casts in native extensions.']
            ],
            'UFSR.UNDEFINSTR' => [
              'undefined_instruction',
              'high',
              'CPU reported an undefined instruction.',
              ['Confirm board/chip target flags and verify branch targets are valid Thumb code.']
            ],
            'UFSR.INVPC' => [
              'invalid_exception_return',
              'high',
              'CPU reported an invalid exception return value.',
              ['Inspect interrupt handlers and stack writes that could corrupt EXC_RETURN.']
            ],
            'BFSR.IMPRECISERR' => [
              'imprecise_bus_fault',
              'medium',
              'CPU reported an imprecise bus fault; PC may be after the actual bad write.',
              ['Look backward from the top frame for peripheral/RAM writes.',
               'Enable more logging around native writes.']
            ],
            'BFSR.PRECISERR' => [
              'precise_bus_fault',
              'medium',
              'CPU reported a precise data bus fault.',
              ['Use BFAR when valid to identify the bad address.']
            ],
            'MMFSR.IACCVIOL' => [
              'instruction_access_violation',
              'high',
              'CPU reported an instruction access violation.',
              ['Check for branch to RAM/data/NULL and corrupted function pointers.']
            ]
          }

          fault_names.each do |name|
            rule = bit_rules[name]
            next unless rule

            category, confidence, message, next_action = rule
            add(category, confidence, message, [name], next_action)
          end
        end

        def diagnose_fault_addresses
          fault_registers = @crash_log.fault_registers || {}
          bfar = fault_registers[:bfar]
          mmfar = fault_registers[:mmfar]

          if bfar && near_zero?(bfar) && FaultRegisters.bfar_valid?(fault_registers)
            add(
              'null_deref',
              'high',
              'BFAR is near zero; likely NULL pointer dereference.',
              ["bfar=#{FaultDecoder.hex(bfar)}", 'BFSR.BFARVALID'],
              ['Inspect native code that dereferences object buffers or optional pointers.']
            )
          end

          if mmfar && near_zero?(mmfar) && FaultRegisters.mmfar_valid?(fault_registers)
            add(
              'null_deref',
              'high',
              'MMFAR is near zero; likely NULL pointer or invalid memory policy access.',
              ["mmfar=#{FaultDecoder.hex(mmfar)}", 'MMFSR.MMARVALID'],
              ['Inspect native loads/stores near the reported PC.']
            )
          end

          return unless bfar && peripheral_address?(bfar)

          add(
            'peripheral_bad_addr',
            'medium',
            'BFAR points into peripheral space; board/chip mismatch or invalid peripheral access is possible.',
            ["bfar=#{FaultDecoder.hex(bfar)}"],
            ['Confirm the firmware target board and peripheral base addresses.']
          )
        end

        def diagnose_memory
          memory = @crash_log.memory_snapshot
          return unless memory&.available?

          if memory.low_heap?
            add(
              'low_heap',
              'medium',
              'Heap free is below 10%; allocator failure paths may be involved.',
              ["heap_free=#{memory.heap_free}", "heap_total=#{memory.heap_total}"],
              ['Reduce allocation pressure or audit native allocation failure handling.']
            )
          end

          if memory.fragmentation == 'high'
            add(
              'heap_fragmentation',
              'medium',
              'Heap fragmentation is high; a large allocation may have failed despite free memory.',
              ["largest_free=#{memory.largest_free}", "heap_free=#{memory.heap_free}"],
              ['Avoid long-lived mixed-size allocations or preallocate native buffers.']
            )
          end

          return unless memory.alloc_fail_count.to_i.positive?

          add(
            'allocation_failure',
            'medium',
            'Allocator failure count is non-zero before the crash.',
            ["alloc_fail_count=#{memory.alloc_fail_count}"],
            ['Check NULL handling after native allocation calls.']
          )
        end

        def diagnose_picogem_gc
          memory = @crash_log.memory_snapshot
          return unless memory&.recent_gc?(@crash_log.uptime_ms)
          return unless top_native_picogem_frame?

          add(
            'gc_dangling_pointer',
            'medium',
            'Last GC occurred shortly before a picogem/native frame; a stale Ruby object buffer pointer is possible.',
            ["last_gc_ms=#{memory.last_gc_ms}", "uptime_ms=#{@crash_log.uptime_ms}", "top_frame=#{top_frame_label}"],
            ['Keep Ruby objects rooted while native code holds pointers.',
             'Avoid caching String/Array internal buffers across GC.']
          )
        end

        def diagnose_irq_reentry
          labels = @frames.map { |frame| frame.location&.function.to_s.downcase }
          has_irq = labels.any? { |label| label.include?('irq') || label.include?('callback') }
          has_vm = labels.any? { |label| label.include?('mrbc') || label.include?('mrb_') || label.include?('vm') }
          return unless has_irq && has_vm

          add(
            'irq_vm_reentry',
            'medium',
            'Stack candidates include both IRQ/callback and Ruby VM frames; Ruby API may have been called from interrupt context.',
            labels.reject(&:empty?).first(4),
            ['Move Ruby VM interaction out of interrupt context and into a scheduler/queue safe point.']
          )
        end

        def add(category, confidence, message, evidence, next_action)
          @diagnosis << Diagnosis.new(
            category: category,
            confidence: confidence,
            message: message,
            evidence: Array(evidence),
            next_action: Array(next_action)
          )
        end

        def dedupe(items)
          seen = {}
          items.each_with_object([]) do |item, result|
            key = [item.category, item.message]
            next if seen[key]

            seen[key] = true
            result << item
          end
        end

        def registers
          @crash_log.registers || Registers.new
        end

        def fault_names
          @fault_names ||= @decoded_faults.map(&:name)
        end

        def ram_address?(address)
          RAM_RANGES.any? { |range| range.cover?(address) }
        end

        def near_zero?(address)
          address < 0x100
        end

        def peripheral_address?(address)
          address >= 0x4000_0000 && address < 0x6000_0000
        end

        def exception_return?(address)
          (address & 0xffff_fff0) == 0xffff_fff0
        end

        def top_native_picogem_frame?
          top_frame_label.include?('mrbgems/') ||
            top_frame_label.include?('picogem') ||
            top_frame_label.match?(/sensor|native|extension/)
        end

        def top_frame_label
          frame = @frames.find { |candidate| candidate.location&.resolved_function? }
          return '' unless frame

          [frame.location.function, frame.location.file].compact.join(' ')
        end
      end
    end
  end
end
