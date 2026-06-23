# frozen_string_literal: true

require 'json'

module PicoRuby
  module Postmortem
    module FaultDecoder
      class RubySourceMap
        attr_reader :path, :build_id, :warnings

        def self.load(path)
          new(path).tap(&:load)
        end

        def initialize(path)
          @path = path
          @data = {}
          @build_id = nil
          @warnings = []
        end

        def load
          @data = JSON.parse(File.read(@path))
          @build_id = @data['build_id']
          self
        rescue JSON::ParserError => e
          @warnings << "could not parse Ruby source map #{@path}: #{e.message}"
          self
        rescue SystemCallError => e
          @warnings << "could not read Ruby source map #{@path}: #{e.message}"
          self
        end

        def apply(crash_log)
          crash_log.raw_warnings.concat(@warnings)
          verify_build_id(crash_log)

          snapshot = crash_log.ruby_snapshot
          return crash_log unless snapshot

          entry = irep_entry(snapshot.irep)
          unless entry
            crash_log.raw_warnings << "Ruby source map has no entry for irep=#{format_irep(snapshot.irep)}"
            return crash_log
          end

          snapshot.file = entry['file'] if blank?(snapshot.file)
          snapshot.method = entry['method'] if blank?(snapshot.method)
          snapshot.line = line_for(entry, snapshot.pc) if snapshot.line.nil?
          crash_log
        end

        private

        def verify_build_id(crash_log)
          return if blank?(@build_id) || blank?(crash_log.build_id) || crash_log.build_id == 'unknown'
          return if @build_id.casecmp?(crash_log.build_id)

          crash_log.raw_warnings << "Ruby source map build-id mismatch: log=#{crash_log.build_id} map=#{@build_id}"
        end

        def irep_entry(irep)
          ireps = @data.fetch('ireps', {})
          irep_keys(irep).filter_map { |key| ireps[key] }.first
        end

        def irep_keys(irep)
          return [] if irep.nil?

          if irep.is_a?(Integer)
            [
              format('0x%08x', irep),
              format('0x%x', irep),
              irep.to_s
            ]
          else
            [irep.to_s]
          end
        end

        def format_irep(irep)
          irep.is_a?(Integer) ? format('0x%08x', irep) : irep.to_s
        end

        def line_for(entry, pc)
          pc_to_line = entry.fetch('pc_to_line', {})
          pc_keys(pc).filter_map { |key| pc_to_line[key] }.first
        end

        def pc_keys(pc)
          return [] if pc.nil?

          if pc.is_a?(Integer)
            [pc.to_s, format('0x%x', pc), format('0x%08x', pc)]
          else
            [pc.to_s]
          end
        end

        def blank?(value)
          value.nil? || value.to_s.empty?
        end
      end
    end
  end
end
