# frozen_string_literal: true

module PicoRuby
  module Postmortem
    module FaultDecoder
      class StackScanner
        def initialize(elf_image:, symbolizer:)
          @elf_image = elf_image
          @symbolizer = symbolizer
        end

        def scan(stack_dump, existing_frames:, max_frames:)
          seen = existing_frame_keys(existing_frames)
          frames = []

          stack_dump.each_word do |word, offset|
            next unless thumb_return_candidate?(word)
            next unless @elf_image.executable_address?(word)

            frame = @symbolizer.resolve_return_address(
              word,
              source: 'stack_scan+0x%02x' % offset,
              confidence: confidence_for(offset, word),
              stack_offset: offset
            )
            key = frame_key(frame)
            next if seen.include?(key)

            seen << key
            frames << frame
            break if frames.length >= max_frames
          end

          frames.sort_by { |frame| frame_score(frame) }
        end

        private

        def thumb_return_candidate?(word)
          word.to_i.positive? && (word.to_i & 1) == 1
        end

        def confidence_for(offset, word)
          location = @symbolizer.location_for(FaultDecoder.normalize_code_address(word))
          return 'medium' if offset <= 0x40 && location.resolved_line?

          'low'
        end

        def existing_frame_keys(frames)
          frames.map { |frame| frame_key(frame) }
        end

        def frame_key(frame)
          location = frame.location
          [
            location&.function,
            location&.file,
            location&.line
          ]
        end

        def frame_score(frame)
          confidence_score = { 'medium' => 0, 'low' => 1 }.fetch(frame.confidence, 2)
          line_score = frame.location&.resolved_line? ? 0 : 1
          [confidence_score, line_score, frame.stack_offset || 0]
        end
      end
    end
  end
end
