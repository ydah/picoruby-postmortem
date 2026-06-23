# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      class Symbolizer
        def initialize(elf_image:, toolchain:)
          @elf_image = elf_image
          @toolchain = toolchain
          @cache = {}
        end

        def resolve(address, source:, confidence:, original_address: address, stack_offset: nil, note: nil)
          normalized = FaultDecoder.normalize_code_address(address)
          location = location_for(normalized)
          ResolvedAddress.new(
            original_address: original_address,
            address: normalized,
            location: location,
            source: source,
            confidence: confidence,
            note: note,
            stack_offset: stack_offset
          )
        end

        def resolve_return_address(lr, source:, confidence:, stack_offset: nil)
          candidates = FaultDecoder.candidate_call_site_addresses(lr)
          resolved = candidates.map do |candidate|
            resolve(
              candidate,
              original_address: lr,
              source: source,
              confidence: confidence,
              stack_offset: stack_offset,
              note: candidate == FaultDecoder.normalize_code_address(lr) ? nil : "call-site approx: #{FaultDecoder.hex(candidate)}"
            )
          end

          resolved.find { |entry| entry.location&.resolved_line? } ||
            resolved.find { |entry| entry.location&.resolved_function? } ||
            resolved.first
        end

        def location_for(address)
          normalized = FaultDecoder.normalize_code_address(address)
          @cache.fetch(normalized) do
            @cache[normalized] = batch_locations([normalized]).fetch(normalized)
          end
        end

        def batch_locations(addresses)
          normalized = addresses.map { |address| FaultDecoder.normalize_code_address(address) }.uniq
          missing = normalized.reject { |address| @cache.key?(address) }
          return @cache.slice(*normalized) if missing.empty?

          result = @toolchain.run(:addr2line, '-e', @elf_image.path, '-a', '-f', '-C', '-i', *missing.map do |address|
            FaultDecoder.hex(address)
          end)
          parsed = result.success? ? parse_addr2line(result.stdout, missing) : {}

          missing.each do |address|
            @cache[address] = parsed[address] || fallback_location(address)
          end

          @cache.slice(*normalized)
        end

        def parse_addr2line(output, requested_addresses)
          lines = output.each_line.map(&:chomp)
          return parse_addr2line_without_markers(lines, requested_addresses) unless lines.any? do |line|
            line.match?(/\A0x[0-9a-fA-F]+\z/)
          end

          grouped = {}
          current = nil
          pairs = []

          flush = lambda do
            grouped[current] = location_from_pairs(pairs, current) if current
            pairs = []
          end

          index = 0
          while index < lines.length
            line = lines[index]
            if line.match?(/\A0x([0-9a-fA-F]+)\z/)
              flush.call
              current = line.to_i(16)
            else
              function = line
              file_line = lines[index + 1]
              pairs << [function, file_line] if file_line
              index += 1
            end
            index += 1
          end
          flush.call
          grouped
        end

        def parse_addr2line_without_markers(lines, requested_addresses)
          grouped = {}
          requested_addresses.each_with_index do |address, index|
            function = lines[index * 2]
            file_line = lines[(index * 2) + 1]
            grouped[address] = location_from_pairs([[function, file_line]], address)
          end
          grouped
        end

        def location_from_pairs(pairs, address)
          primary_function, primary_file_line = pairs.first
          file, line = parse_file_line(primary_file_line)
          inlines = pairs.drop(1).map do |function, file_line|
            inline_file, inline_line = parse_file_line(file_line)
            SourceLocation.new(function: function, file: inline_file, line: inline_line, inlines: [])
          end

          location = SourceLocation.new(
            function: primary_function,
            file: file,
            line: line,
            inlines: inlines
          )
          location.resolved? ? location : fallback_location(address)
        end

        def parse_file_line(file_line)
          return [nil, nil] if file_line.nil? || file_line == '??:0' || file_line == '??:?'

          match = file_line.match(/\A(.+):(\d+)(?::\d+)?\z/)
          return [file_line, nil] unless match

          [match[1], match[2].to_i]
        end

        def fallback_location(address)
          symbol = @elf_image.nearest_symbol(address)
          return SourceLocation.new(function: '??', file: nil, line: nil, inlines: []) unless symbol

          SourceLocation.new(function: symbol.name, file: nil, line: nil, inlines: [])
        end
      end
    end
  end
end
