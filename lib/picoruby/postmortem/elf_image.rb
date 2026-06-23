# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      class ElfImage
        METADATA_PATTERNS = {
          build_git: /
            (?:
              picoruby_build_git|build_git|PICORUBY_BUILD_GIT
            )
            [=:]\s*([0-9a-fA-F]{7,40})
          /x,
          board: /(?:picoruby_board|board|PICORUBY_BOARD)[=:]\s*([A-Za-z0-9_.-]+)/,
          vm: /(?:picoruby_vm|vm|PICORUBY_VM)[=:]\s*([A-Za-z0-9_.-]+)/
        }.freeze

        attr_reader :path, :toolchain, :sections, :symbols, :warnings, :build_id, :build_git, :board, :vm, :map_path

        def initialize(path, toolchain:, map_path: nil)
          @path = path
          @toolchain = toolchain
          @map_path = map_path
          @sections = []
          @symbols = []
          @warnings = []
          @build_id = nil
          @build_git = nil
          @board = nil
          @vm = nil
        end

        def load
          load_sections
          load_symbols
          load_build_id
          load_metadata
          load_linker_map
          self
        end

        def executable_sections
          @sections.select(&:executable?)
        end

        def executable_address?(address)
          normalized = FaultDecoder.normalize_code_address(address)
          executable = executable_sections
          return executable.any? { |section| section.include?(normalized) } unless executable.empty?

          text_symbols = @symbols.select(&:text?)
          return false if text_symbols.empty?

          min = text_symbols.first.address
          max = text_symbols.last.address + 0x1000
          normalized >= min && normalized < max
        end

        def nearest_symbol(address)
          normalized = FaultDecoder.normalize_code_address(address)
          candidates = @symbols.select { |symbol| symbol.text? && symbol.address <= normalized }
          candidates.max_by(&:address)
        end

        def symbol_offset(address, symbol = nearest_symbol(address))
          return nil unless symbol

          FaultDecoder.normalize_code_address(address) - symbol.address
        end

        private

        def load_sections
          result = @toolchain.run(:readelf, '-S', '--wide', @path)
          if result.success?
            @sections = parse_readelf_sections(result.stdout)
            return
          end

          @warnings << "readelf -S failed: #{result.stderr.strip}"
          fallback = @toolchain.run(:objdump, '-h', '--wide', @path)
          if fallback.success?
            @sections = parse_objdump_sections(fallback.stdout)
          else
            @warnings << "objdump -h failed: #{fallback.stderr.strip}"
          end
        end

        def load_symbols
          result = @toolchain.run(:nm, '-n', '--defined-only', '--demangle', @path)
          unless result.success?
            @warnings << "nm failed: #{result.stderr.strip}"
            @symbols = []
            return
          end

          @symbols = parse_nm(result.stdout)
        end

        def load_build_id
          result = @toolchain.run(:readelf, '-n', @path)
          return unless result.success?

          match = result.stdout.match(/Build ID:\s*([0-9a-fA-F]+)/)
          @build_id = match[1] if match
        end

        def parse_readelf_sections(output)
          output.each_line.filter_map do |line|
            match = line.match(/^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([A-Z]+)?/)
            next unless match

            Section.new(
              name: match[1],
              vma: match[2].to_i(16),
              size: match[3].to_i(16),
              flags: match[4].to_s
            )
          end
        end

        def parse_objdump_sections(output)
          output.each_line.filter_map do |line|
            match = line.match(/^\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)/)
            next unless match

            Section.new(
              name: match[1],
              size: match[2].to_i(16),
              vma: match[3].to_i(16),
              flags: match[1] == '.text' ? 'AX' : ''
            )
          end
        end

        def parse_nm(output)
          output.each_line.filter_map do |line|
            stripped = line.strip
            next if stripped.empty?

            match = stripped.match(/\A([0-9a-fA-F]+)\s+(?:([0-9a-fA-F]+)\s+)?([A-Za-z?])\s+(.+)\z/)
            next unless match

            Symbol.new(
              address: match[1].to_i(16),
              size: match[2]&.to_i(16),
              type: match[3],
              name: match[4].strip
            )
          end.sort_by(&:address)
        end

        def load_metadata
          bytes = File.binread(@path, 16 * 1024 * 1024)
          METADATA_PATTERNS.each do |key, pattern|
            match = bytes.match(pattern)
            instance_variable_set(:"@#{key}", match[1]) if match
          end
        rescue SystemCallError, ArgumentError => e
          @warnings << "could not scan ELF metadata: #{e.message}"
        end

        def load_linker_map
          return unless @map_path

          linker_map = LinkerMap.load(@map_path)
          @warnings.concat(linker_map.warnings)
          merge_map_sections(linker_map.sections)
          merge_map_symbols(linker_map.symbols)
        end

        def merge_map_sections(sections)
          sections.each do |section|
            next if @sections.any? { |existing| existing.name == section.name && existing.vma == section.vma }

            @sections << section
          end
          @sections.sort_by!(&:vma)
        end

        def merge_map_symbols(symbols)
          executable = executable_sections
          symbols.each do |symbol|
            next unless executable.empty? || executable.any? { |section| section.include?(symbol.address) }
            next if @symbols.any? { |existing| existing.address == symbol.address && existing.name == symbol.name }

            @symbols << symbol
          end
          @symbols.sort_by!(&:address)
        end
      end
    end
  end
end
