# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      class LinkerMap
        SYMBOL_LINE = /\A\s*(0x[0-9a-fA-F]+)\s+([A-Za-z_$][A-Za-z0-9_.$:@<>~+-]*)\b/
        SECTION_LINE = /\A\s*(\.[A-Za-z0-9_.$]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\b/

        attr_reader :path, :sections, :symbols, :warnings

        def self.load(path)
          new(path).tap(&:load)
        end

        def initialize(path)
          @path = path
          @sections = []
          @symbols = []
          @warnings = []
        end

        def load
          parse(File.read(@path))
          self
        rescue SystemCallError => e
          @warnings << "could not read linker map #{@path}: #{e.message}"
          self
        end

        private

        def parse(text)
          text.each_line do |line|
            parse_section(line)
            parse_symbol(line)
          end
          @symbols.sort_by!(&:address)
        end

        def parse_section(line)
          match = line.match(SECTION_LINE)
          return unless match

          @sections << Section.new(
            name: match[1],
            vma: match[2].to_i(16),
            size: match[3].to_i(16),
            flags: executable_section_name?(match[1]) ? 'AX' : ''
          )
        end

        def parse_symbol(line)
          match = line.match(SYMBOL_LINE)
          return unless match

          name = match[2]
          return if name.start_with?('.')

          @symbols << Symbol.new(
            address: match[1].to_i(16),
            type: 'T',
            name: name,
            size: nil
          )
        end

        def executable_section_name?(name)
          name == '.text' ||
            name == '.ram_text' ||
            name.start_with?('.time_critical')
        end
      end
    end
  end
end
