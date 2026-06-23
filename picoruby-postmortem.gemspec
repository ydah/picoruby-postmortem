# frozen_string_literal: true

require_relative 'lib/picoruby/postmortem/version'

Gem::Specification.new do |spec|
  spec.name = 'picoruby-postmortem'
  spec.version = PicoRuby::Postmortem::VERSION
  spec.summary = 'Decode PicoRuby/R2P2 Cortex-M HardFault logs with matching ELF files'
  spec.description = 'Host-side CLI for symbolication and first-pass diagnosis of PicoRuby/R2P2 HardFault logs.'
  spec.authors = ['Yudai Takada']
  spec.email = ['t.yudai92@gmail.com']
  spec.license = 'MIT'
  spec.required_ruby_version = '>= 3.2'

  spec.files = Dir[
    'lib/**/*.rb',
    'exe/*',
    'README.md',
    'LICENSE.txt'
  ]
  spec.bindir = 'exe'
  spec.executables = ['picoruby-postmortem']
  spec.require_paths = ['lib']

  spec.add_development_dependency 'minitest', '>= 5.0'
  spec.add_development_dependency 'rake', '>= 13.0'
end
