import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:gui/src/ui/widgets/workspace_primitives.dart';

void main() {
  testWidgets(
    'SpaceAvatar renders dedicated home icon for Personal Space unless custom icon is set',
    (tester) async {
      await tester.pumpWidget(
        const MaterialApp(
          home: Scaffold(
            body: Row(
              children: [
                SpaceAvatar(
                  spaceHex: 'aaaa1111',
                  name: 'Personal Space',
                  isPersonal: true,
                ),
                SpaceAvatar(
                  spaceHex: 'bbbb2222',
                  name: 'Project Alpha',
                  isPersonal: false,
                ),
              ],
            ),
          ),
        ),
      );

      expect(find.byIcon(Icons.home_rounded), findsOneWidget);
      expect(find.text('P'), findsOneWidget);

      final svgDataUrl =
          'data:image/svg+xml;base64,${base64Encode(utf8.encode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>'))}';

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SpaceAvatar(
              spaceHex: 'aaaa1111',
              name: 'Personal Space',
              iconDataUrl: svgDataUrl,
              isPersonal: true,
            ),
          ),
        ),
      );

      expect(find.byIcon(Icons.home_rounded), findsNothing);
    },
  );
}
