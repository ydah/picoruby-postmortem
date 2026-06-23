# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      module FaultRegisters
        HFSR_BITS = {
          1 => ['HFSR.VECTTBL', 'Bus fault on vector table read.'],
          30 => ['HFSR.FORCED', 'Configurable fault escalated to HardFault.'],
          31 => ['HFSR.DEBUGEVT', 'Debug event occurred.']
        }.freeze

        MMFSR_BITS = {
          0 => ['MMFSR.IACCVIOL', 'Instruction access violation.'],
          1 => ['MMFSR.DACCVIOL', 'Data access violation.'],
          3 => ['MMFSR.MUNSTKERR', 'MemManage fault during unstacking.'],
          4 => ['MMFSR.MSTKERR', 'MemManage fault during stacking.'],
          7 => ['MMFSR.MMARVALID', 'MMFAR contains a valid fault address.']
        }.freeze

        BFSR_BITS = {
          8 => ['BFSR.IBUSERR', 'Instruction bus error.'],
          9 => ['BFSR.PRECISERR', 'Precise data bus fault.'],
          10 => ['BFSR.IMPRECISERR', 'Imprecise data bus fault; PC may be after the cause.'],
          11 => ['BFSR.UNSTKERR', 'Bus fault during exception unstacking.'],
          12 => ['BFSR.STKERR', 'Bus fault during exception stacking.'],
          15 => ['BFSR.BFARVALID', 'BFAR contains a valid fault address.']
        }.freeze

        UFSR_BITS = {
          16 => ['UFSR.UNDEFINSTR', 'Undefined instruction.'],
          17 => ['UFSR.INVSTATE', 'Invalid EPSR or Thumb state.'],
          18 => ['UFSR.INVPC', 'Invalid exception return value.'],
          19 => ['UFSR.NOCP', 'Coprocessor instruction executed while unavailable or disabled.'],
          24 => ['UFSR.UNALIGNED', 'Unaligned memory access.'],
          25 => ['UFSR.DIVBYZERO', 'Divide by zero.']
        }.freeze

        CFSR_BITS = MMFSR_BITS.merge(BFSR_BITS).merge(UFSR_BITS).freeze

        module_function

        def decode(fault_registers)
          registers = fault_registers || {}
          bits = []
          bits.concat(decode_register(:hfsr, registers[:hfsr], HFSR_BITS))
          bits.concat(decode_register(:cfsr, registers[:cfsr], CFSR_BITS))
          bits
        end

        def names(fault_registers)
          decode(fault_registers).map(&:name)
        end

        def flag?(fault_registers, name)
          names(fault_registers).include?(name)
        end

        def bfar_valid?(fault_registers)
          flag?(fault_registers, 'BFSR.BFARVALID')
        end

        def mmfar_valid?(fault_registers)
          flag?(fault_registers, 'MMFSR.MMARVALID')
        end

        def decode_register(register, value, bit_table)
          return [] if value.nil?

          bit_table.filter_map do |bit, (name, message)|
            next unless (value & (1 << bit)) != 0

            DecodedFaultBit.new(name: name, message: message, register: register, bit: bit)
          end
        end
      end
    end
  end
end
