# frozen_string_literal: true

require 'open3'

module PicoRuby
  module Postmortem
    module FaultDecoder
      class Toolchain
        TOOLS = {
          addr2line: 'addr2line',
          nm: 'nm',
          objdump: 'objdump',
          readelf: 'readelf'
        }.freeze

        MissingTools = Class.new(Error)

        attr_reader :paths

        def self.detect(explicit: {}, prefix: nil, env_path: ENV.fetch('PATH', ''))
          paths = {}
          missing = []

          TOOLS.each do |key, basename|
            path = find_tool(key, basename, explicit[key], prefix, env_path)
            path ? paths[key] = path : missing << basename
          end

          unless missing.empty?
            install_hint = 'Install Arm GNU Toolchain, for example: brew install arm-none-eabi-gcc'
            raise MissingTools, "missing toolchain tools: #{missing.join(', ')}. #{install_hint}"
          end

          new(paths)
        end

        def self.find_tool(_key, basename, explicit, prefix, env_path)
          return explicit if explicit && executable_path?(explicit)

          candidates = []
          candidates << "#{prefix}#{basename}" if prefix
          candidates << "arm-none-eabi-#{basename}"
          candidates << "llvm-#{basename}"
          candidates << basename
          candidates.uniq.each do |candidate|
            found = search_path(candidate, env_path)
            return found if found
          end
          nil
        end

        def self.search_path(command, env_path)
          return command if command.include?(File::SEPARATOR) && executable_path?(command)

          env_path.split(File::PATH_SEPARATOR).each do |dir|
            path = File.join(dir, command)
            return path if executable_path?(path)
          end
          nil
        end

        def self.executable_path?(path)
          File.file?(path) && File.executable?(path)
        end

        def initialize(paths)
          @paths = paths
        end

        def [](tool)
          @paths.fetch(tool)
        end

        def run(tool, *args)
          stdout, stderr, status = Open3.capture3(self[tool], *args)
          CommandResult.new(tool: tool, args: args, stdout: stdout, stderr: stderr, status: status)
        end

        def describe
          @paths.map { |tool, path| "#{tool}=#{path}" }.join("\n")
        end
      end

      CommandResult = Struct.new(:tool, :args, :stdout, :stderr, :status, keyword_init: true) do
        def success?
          status.success?
        end

        def command
          ([tool] + args).join(' ')
        end
      end
    end
  end
end
