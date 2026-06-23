# frozen_string_literal: true

require_relative 'text_reporter'

module PicoRuby
  module Postmortem
    module FaultDecoder
      module Report
        class MarkdownReporter < TextReporter
          def render
            body = super
            <<~MARKDOWN.chomp
              ```text
              #{body}
              ```
            MARKDOWN
          end
        end
      end
    end
  end
end
