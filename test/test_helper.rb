# frozen_string_literal: true

require 'fileutils'
require 'minitest/autorun'
require 'rbconfig'
require 'stringio'
require 'tmpdir'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'picoruby/postmortem/fault_decoder'
require 'picoruby/postmortem/cli'

module FixtureSupport
  ROOT = File.expand_path('..', __dir__)
  FIXTURES = File.join(ROOT, 'test', 'fixtures')

  def fixture_path(*parts)
    File.join(FIXTURES, *parts)
  end

  def create_fake_toolchain(dir)
    ruby = RbConfig.ruby
    scripts = {
      readelf: <<~RUBY,
        #!#{ruby}
        if ARGV.include?("-S")
          puts "  [ 1] .text             PROGBITS        10000000 000100 000100 00  AX  0   0  4"
          puts "  [ 2] .ram_text         PROGBITS        20000000 000200 000040 00  AX  0   0  4"
          puts "  [ 3] .data             PROGBITS        20001000 000300 000020 00  WA  0   0  4"
        elsif ARGV.include?("-n")
          puts "Displaying notes found in: .note.gnu.build-id"
          puts "    Build ID: abcdef1234"
        end
      RUBY
      nm: <<~RUBY,
        #!#{ruby}
        puts "10000000 T leaf"
        puts "10000040 T middle"
        puts "10000060 T top"
        puts "10000080 T irq_callback"
        puts "100000a0 T mrbc_vm_exec"
      RUBY
      objdump: <<~RUBY,
        #!#{ruby}
        puts "  0 .text 00000100 10000000 10000000 00000100 2**2"
      RUBY
      addr2line: <<~'RUBY'
        #!/usr/bin/env ruby
        addresses = ARGV.grep(/\A0x[0-9a-fA-F]+\z/)
        addresses.each do |address|
          value = address.to_i(16)
          function, line =
            case value
            when 0x10000000..0x1000003f
              ["leaf", 1]
            when 0x10000040..0x1000005f
              ["middle", 2]
            when 0x10000060..0x1000007f
              ["top", 3]
            when 0x10000080..0x1000009f
              ["irq_callback", 4]
            else
              ["mrbc_vm_exec", 5]
            end
          puts "0x%08x" % value
          puts function
          puts "/repo/src/tiny_fault.c:#{line}"
        end
      RUBY
    }

    scripts.each_with_object({}) do |(tool, content), paths|
      path = File.join(dir, "arm-none-eabi-#{tool}")
      File.write(path, content)
      FileUtils.chmod('+x', path)
      paths[tool] = path
    end
  end

  def fake_elf(dir, content: 'fake elf')
    path = File.join(dir, 'R2P2.elf')
    File.binwrite(path, content)
    path
  end

  def fake_elf_metadata(build_git: 'abc1234', board: 'pico2_w', vm: 'picoruby')
    [
      "picoruby_build_git=#{build_git}",
      "picoruby_board=#{board}",
      "picoruby_vm=#{vm}"
    ].join("\0")
  end
end

module Minitest
  class Test
    include FixtureSupport
  end
end
