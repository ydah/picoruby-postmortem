# frozen_string_literal: true

require 'rake/testtask'

Rake::TestTask.new(:test) do |test|
  test.libs << 'lib'
  test.libs << 'test'
  test.pattern = 'test/test_*.rb'
end

task default: :test
